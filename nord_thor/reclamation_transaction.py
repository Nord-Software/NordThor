"""Recoverable reclamation of orphaned native library objects."""

import json
import os
import shutil
import stat
import tempfile
import uuid

from pathlib import Path

from .approval import authorize
from .installation import (
    installation_lock,
    require_no_pending_transactions,
    verify_object,
)
from .inventory import PackageInventory
from .package import SHA256
from .reclamation import review_reclamation
from .removal import RemovalError
from .inventory_lookup import matching_record
from .resolver import package_identity
from .staging import sync_directory, validate_staging_root


PENDING = "reclamation-pending"


def inventory_for(store):
    validate_staging_root(store)
    validate_staging_root(store / "objects")

    path = store / "inventory.sqlite3"
    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink != 1
        or info.st_mode & 0o077
    ):
        raise RemovalError("Invalid reclamation inventory.")

    return PackageInventory(path)


def recover_reclamation_locked(store, inventory):
    """Recover using durable inventory state under the installation lock."""

    pending = store / PENDING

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
        raise RemovalError("Invalid reclamation journal.")

    journal = json.loads(journal_path.read_text())
    review = journal["review"]
    record = journal["record"]

    identity = package_identity(record["manifest"])
    artifact = record["artifactSha256"]

    if (
        not SHA256.fullmatch(artifact)
        or record["manifest"]["type"] != "library"
        or review["operation"] != "reclaim"
        or review["artifactSha256"] != artifact
        or identity != (
            review["package"],
            review["version"],
            review["architecture"],
        )
    ):
        raise RemovalError("Invalid reclamation identity.")

    objects = store / "objects"
    active = objects / artifact
    retired = pending / "object"

    current = matching_record(inventory, identity)

    if current == record:
        if os.path.lexists(retired):
            if os.path.lexists(active):
                raise RemovalError("Ambiguous reclamation rollback.")

            validate_staging_root(retired)
            retired.rename(active)
            sync_directory(objects)
            sync_directory(pending)

        elif not os.path.lexists(active):
            raise RemovalError("Missing retained library object.")

        validate_staging_root(active)
        state = "rolled-back"

    elif current is None:
        if os.path.lexists(active):
            raise RemovalError("Unexpected active library object.")

        if any(
            item["artifactSha256"] == artifact
            for item in inventory.installed()
        ):
            raise RemovalError("Library artifact remains referenced.")

        if os.path.lexists(retired):
            validate_staging_root(retired)
            shutil.rmtree(retired)
            sync_directory(pending)

        state = "reclaimed"

    else:
        raise RemovalError("Library identity changed during recovery.")

    history = store / f"reclamation-{state}-{uuid.uuid4().hex}"
    pending.rename(history)
    sync_directory(store)

    return {
        **review,
        "state": state,
        "history": str(history),
    }


def reclaim_library(
    store, package, version, architecture, policy, *, provider
):
    """Internal engine; caller establishes administrative authority."""

    store = Path(store).absolute()
    inventory = inventory_for(store)
    identity = (package, version, architecture)

    with installation_lock(store):
        require_no_pending_transactions(store)

        def inspect():
            review = review_reclamation(inventory, *identity)
            record = matching_record(inventory, identity)

            artifact = review["artifactSha256"]

            if any(
                item["artifactSha256"] == artifact
                and package_identity(item["manifest"]) != identity
                for item in inventory.installed()
            ):
                raise RemovalError("Artifact has another inventory owner.")

            with tempfile.TemporaryDirectory(
                prefix=".reclaim-verify-", dir=store
            ) as scratch:
                verify_object(
                    store / "objects" / artifact,
                    record,
                    policy,
                    architecture,
                    Path(scratch),
                )

            return review, record

        review, record = inspect()

        if not authorize(review, "reclaim", provider):
            raise RemovalError("Dependency reclamation denied.")

        if inspect() != (review, record):
            raise RemovalError("Reclamation target changed.")

        pending = store / PENDING
        temporary = Path(tempfile.mkdtemp(
            prefix=".reclamation-", dir=store
        ))

        try:
            journal = temporary / "journal.json"

            with journal.open("x") as output:
                json.dump(
                    {"review": review, "record": record},
                    output,
                    sort_keys=True,
                )
                output.flush()
                os.fchmod(output.fileno(), 0o600)
                os.fsync(output.fileno())

            sync_directory(temporary)
            temporary.rename(pending)
            sync_directory(store)

        finally:
            if temporary.exists():
                shutil.rmtree(temporary)

        objects = store / "objects"
        active = objects / review["artifactSha256"]

        try:
            active.rename(pending / "object")
            sync_directory(objects)
            sync_directory(pending)

            inventory.record_removed(
                *identity,
                expected_artifact_sha256=review["artifactSha256"],
            )

        except Exception:
            recover_reclamation_locked(store, inventory)
            raise

        return recover_reclamation_locked(store, inventory)
