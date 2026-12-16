"""Recoverable native application removal in a development store."""

import json
import os
import shutil
import tempfile
import uuid

from pathlib import Path

from .approval import authorize
from .installation import installation_lock
from .inventory import PackageInventory
from .removal import RemovalError, review_removal
from .resolver import package_identity
from .staging import sync_directory, validate_staging_root
from .system_install import prepare_committed_bundle

from nord_user_api.lifecycle import (
    application_filename,
    retire_application,
    restore_application,
)

from nord_user_api.publisher import (
    digest as publication_digest,
    protected_directory,
    verify_published,
)


def locations(store):
    """Resolve the existing isolated publication environment."""

    if os.geteuid() == 0:
        raise RemovalError(
            "Development removal cannot run as root."
        )

    store = Path(store).absolute()
    validate_staging_root(store)

    sandbox = store / "publication-sandbox"
    validate_staging_root(sandbox)

    space = sandbox / "ApplicationSpace"
    applications = space / "NordOS/Applications"

    for directory in (
        space,
        space / "NordOS",
        applications,
    ):
        protected_directory(directory, os.geteuid())

    quarantine = sandbox / "Quarantine"
    validate_staging_root(quarantine)

    return store, applications, quarantine


def matching_record(inventory, identity):
    matches = [
        record
        for record in inventory.installed(identity[0])
        if package_identity(record["manifest"]) == identity
    ]

    if len(matches) > 1:
        raise RemovalError("Ambiguous inventory state.")

    return matches[0] if matches else None


def recover_locked(store, applications, inventory):
    """Resolve an interrupted removal using durable inventory state."""

    pending = store / "removal-pending"

    if not os.path.lexists(pending):
        return {"state": "none"}

    validate_staging_root(pending)

    journal = json.loads(
        (pending / "journal.json").read_text()
    )

    review = journal["review"]
    record = journal["record"]
    application = review["application"]
    identity = package_identity(record["manifest"])

    filename = application_filename(application)
    active = applications / filename
    retired = pending / filename

    current = matching_record(inventory, identity)

    def verify(path):
        receipt = verify_published(
            path, owner=os.geteuid()
        )

        if (
            publication_digest(receipt)
            != review["publishedReceiptSha256"]
        ):
            raise RemovalError(
                "Publication changed during removal."
            )

    if current == record:
        # Inventory deletion did not commit.
        if retired.exists() and not os.path.lexists(active):
            verify(retired)

            restore_application(
                applications,
                pending,
                application,
                owner=os.geteuid(),
            )

        elif active.exists() and not os.path.lexists(retired):
            verify(active)

        else:
            raise RemovalError(
                "Ambiguous interrupted retirement."
            )

        state = "rolled-back"

    elif current is None:
        # Inventory deletion committed.
        if os.path.lexists(active) or not retired.exists():
            raise RemovalError(
                "Inconsistent completed removal."
            )

        verify(retired)
        state = "removed"

    else:
        raise RemovalError(
            "Installed package changed during recovery."
        )

    history = store / (
        f"removal-{state}-{uuid.uuid4().hex}"
    )

    pending.rename(history)
    sync_directory(store)

    return {
        **review,
        "state": state,
        "history": str(history),
    }


def recover_development_removal(store):
    """Recover before performing further package operations."""

    store, applications, _ = locations(store)
    inventory = PackageInventory(store / "inventory.sqlite3")

    with installation_lock(store):
        return recover_locked(
            store, applications, inventory
        )


def remove_development_application(
    store,
    package,
    version,
    architecture,
    policy,
    *,
    provider,
):
    """Remove a verified application in a development store."""

    store, applications, quarantine = locations(store)

    return _remove_application(
        store,
        applications,
        quarantine,
        package,
        version,
        architecture,
        policy,
        provider=provider,
    )


def _remove_application(
    store,
    applications,
    quarantine,
    package,
    version,
    architecture,
    policy,
    *,
    provider,
):
    """Shared transaction engine.

    The caller must establish trusted paths and
    administrative authority before entering.
    """

    inventory = PackageInventory(store / "inventory.sqlite3")
    identity = (package, version, architecture)

    with installation_lock(store):

        pending = store / "removal-pending"

        if os.path.lexists(pending):
            raise RemovalError(
                "Interrupted removal requires recovery."
            )

        def inspect():
            review = review_removal(
                inventory, *identity
            )

            record = matching_record(inventory, identity)

            snapshot, expected = prepare_committed_bundle(
                record,
                store / "objects",
                quarantine,
                policy,
                architecture,
            )

            try:
                active = applications / application_filename(
                    review["application"]
                )

                receipt = verify_published(
                    active, owner=os.geteuid()
                )

                if (
                    receipt["approved_sha256"]
                    != expected["sha256"]
                ):
                    raise RemovalError(
                        "Publication does not match committed package."
                    )

                review.update({
                    "approvedPublicationSha256":
                        receipt["approved_sha256"],
                    "publishedReceiptSha256":
                        publication_digest(receipt),
                })

                return review, record

            finally:
                shutil.rmtree(snapshot)

        review, record = inspect()

        if not authorize(review, "remove", provider):
            raise RemovalError("Package removal denied.")

        if inspect() != (review, record):
            raise RemovalError(
                "Removal target changed after authorization."
            )

        # Persist recovery information before retiring anything.
        temporary = Path(tempfile.mkdtemp(
            prefix=".removal-",
            dir=store,
        ))

        try:
            journal = temporary / "journal.json"

            with journal.open("x") as output:
                json.dump({
                    "review": review,
                    "record": record,
                }, output, sort_keys=True)

                output.flush()
                os.fchmod(output.fileno(), 0o600)
                os.fsync(output.fileno())

            sync_directory(temporary)
            temporary.rename(pending)
            sync_directory(store)

        finally:
            if temporary.exists():
                shutil.rmtree(temporary)

        try:
            retire_application(
                applications,
                pending,
                review["application"],
                owner=os.geteuid(),
            )

            inventory.record_removed(
                *identity,
                expected_artifact_sha256=review["artifactSha256"],
            )

        except Exception:
            recover_locked(
                store, applications, inventory
            )
            raise

        return recover_locked(
            store, applications, inventory
        )
