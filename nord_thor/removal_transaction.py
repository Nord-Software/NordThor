"""Recoverable native application removal in a development store."""

import json
import os
import shutil
import stat
import tempfile
import uuid

from pathlib import Path

from .approval import authorize
from .installation import (
    InstallationError,
    installation_lock,
    require_no_pending_transactions,
)
from .inventory import PackageInventory
from .inventory_lookup import matching_record
from .removal import RemovalError, review_removal
from .package import SHA256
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


def recover_locked(store, applications, inventory):
    """Resolve an interrupted removal using durable inventory state."""

    pending = store / "removal-pending"

    if not os.path.lexists(pending):
        return {"state": "none"}

    validate_staging_root(pending)

    journal_path = pending / "journal.json"
    info = journal_path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink != 1
        or info.st_mode & 0o077
    ):
        raise RemovalError("Invalid removal journal.")

    journal = json.loads(journal_path.read_text())

    review = journal["review"]
    record = journal["record"]
    application = review["application"]
    identity = package_identity(record["manifest"])

    filename = application_filename(application)
    active = applications / filename
    retired = pending / filename

    artifact = record["artifactSha256"]

    if (
        not SHA256.fullmatch(artifact)
        or artifact != review["artifactSha256"]
        or record["manifest"]["type"] != "application"
        or review["operation"] != "remove"
        or identity != (
            review["package"],
            review["version"],
            review["architecture"],
        )
    ):
        raise RemovalError("Invalid removal journal identity.")

    objects = store / "objects"
    validate_staging_root(objects)

    committed_object = objects / artifact
    retired_object = pending / "object"

    current = matching_record(inventory, identity)
    cleanup = pending / "cleanup-authorized"
    cleanup_started = os.path.lexists(cleanup)

    if cleanup_started:
        info = cleanup.lstat()

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
            or info.st_size != 0
            or current is not None
        ):
            raise RemovalError("Invalid removal cleanup state.")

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

        if os.path.lexists(retired_object):
            if os.path.lexists(committed_object):
                raise RemovalError(
                    "Ambiguous package object rollback."
                )

            validate_staging_root(retired_object)
            retired_object.rename(committed_object)
            sync_directory(objects)
            sync_directory(pending)

        validate_staging_root(committed_object)

        state = "rolled-back"

    elif current is None:
        # Inventory deletion committed. Never restore payloads.
        if os.path.lexists(active):
            raise RemovalError(
                "Inconsistent completed removal."
            )

        if any(
            item["artifactSha256"] == artifact
            for item in inventory.installed()
        ):
            raise RemovalError(
                "Application artifact remains referenced."
            )

        if not cleanup_started:
            verify(retired)

            if os.path.lexists(committed_object):
                if os.path.lexists(retired_object):
                    raise RemovalError(
                        "Ambiguous retired package object."
                    )

                validate_staging_root(committed_object)
                committed_object.rename(retired_object)
                sync_directory(objects)
                sync_directory(pending)

            validate_staging_root(retired_object)

            # Persist the verified cleanup boundary before deletion.
            descriptor = os.open(
                cleanup,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )

            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

            sync_directory(pending)

        if os.path.lexists(committed_object):
            raise RemovalError(
                "Unexpected active package object during cleanup."
            )

        # Deletion is resumable, including partially removed trees.
        for payload in (retired, retired_object):
            if os.path.lexists(payload):
                protected_directory(payload, os.geteuid())
                shutil.rmtree(payload)
                sync_directory(pending)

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

        try:
            require_no_pending_transactions(store)
        except InstallationError as error:
            raise RemovalError(str(error)) from error

        def inspect():
            review = review_removal(
                inventory, *identity
            )

            record = matching_record(inventory, identity)

            artifact = record["artifactSha256"]

            if any(
                item["artifactSha256"] == artifact
                and package_identity(item["manifest"]) != identity
                for item in inventory.installed()
            ):
                raise RemovalError(
                    "Application artifact has another inventory owner."
                )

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

            objects = store / "objects"
            committed_object = objects / review["artifactSha256"]

            validate_staging_root(committed_object)
            committed_object.rename(pending / "object")

            sync_directory(objects)
            sync_directory(pending)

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
