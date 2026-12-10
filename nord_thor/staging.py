"""Isolated native package transaction staging."""

import hashlib
import json
import os
import shutil
import stat
import tempfile
import uuid

from pathlib import Path

from .authentication import (
    MAX_ARCHIVE_SIZE,
    MAX_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
    copy_bounded,
    verify_package,
)

from .resolver import resolve_dependencies


MAX_TRANSACTION_BYTES = 4 * 1024 ** 3
MAX_TRANSACTION_PACKAGES = 64


class StagingError(ValueError):
    pass


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sync_directory(path):
    descriptor = os.open(
        path,
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
    )

    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sync_file(path):
    with path.open("rb") as stream:
        os.fsync(stream.fileno())


def validate_staging_root(path):
    """Require a private staging directory."""

    information = path.lstat()

    if (
        not stat.S_ISDIR(information.st_mode)
        or information.st_uid != os.geteuid()
        or information.st_mode & 0o077
    ):
        raise StagingError(
            "Staging root must be private to the caller."
        )


def stage_transaction(
    root_package,
    dependencies,
    inventory,
    staging_root,
    architecture,
    *,
    trust_policy=None,
):
    """Prepare an authenticated, unactivated transaction.

    Each package input contains:
        package, signature, public key, publisher

    Staging does not modify the installed package inventory
    or grant installation authority.
    """

    staging_root = Path(staging_root).absolute()

    validate_staging_root(staging_root)

    inputs = [root_package, *dependencies]

    if len(inputs) > MAX_TRANSACTION_PACKAGES:
        raise StagingError(
            "Transaction package limit exceeded."
        )

    transaction_id = (
        "transaction-" + uuid.uuid4().hex
    )

    destination = staging_root / transaction_id

    working = Path(tempfile.mkdtemp(
        prefix=".pending-",
        dir=staging_root,
    ))

    try:
        artifact_root = working / "artifacts"
        artifact_root.mkdir(mode=0o700)

        records = []
        snapshots = {}
        total = 0

        for index, entry in enumerate(inputs):
            package, signature, key, publisher = entry

            package = Path(package)

            if package.suffix != ".npkg":
                raise StagingError(
                    "Expected a .npkg package."
                )

            directory = artifact_root / str(index)
            directory.mkdir(mode=0o700)

            package_copy = directory / "package.npkg"
            signature_copy = directory / "package.npkg.sig"
            key_copy = directory / "publisher.pem"

            remaining = MAX_TRANSACTION_BYTES - total

            digest = copy_bounded(
                package,
                package_copy,
                min(MAX_ARCHIVE_SIZE, remaining),
            )

            total += package_copy.stat().st_size

            copy_bounded(
                signature,
                signature_copy,
                ED25519_SIGNATURE_SIZE,
            )

            copy_bounded(
                key,
                key_copy,
                MAX_PUBLIC_KEY_SIZE,
            )

            # Authenticate the staged bytes, not the
            # original externally supplied file.
            verified = verify_package(
                package_copy,
                signature_copy,
                key_copy,
                publisher,
                architecture,
            )

            if verified["artifactSha256"] != digest:
                raise StagingError(
                    "Staged artifact identity changed."
                )

            if trust_policy is not None:
                verified = trust_policy.require(verified)

            records.append(verified)

            snapshots.setdefault(
                digest,
                (directory, verified),
            )

        plan = resolve_dependencies(
            records[0],
            records[1:],
            inventory.installed(),
            architecture,
        )

        retained = set()
        artifacts = []

        for item in plan["packages"]:
            if item["action"] != "install":
                continue

            digest = item["artifactSha256"]

            if digest not in snapshots:
                raise StagingError(
                    "Required artifact is not staged."
                )

            directory, verified = snapshots[digest]

            retained.add(directory)

            artifacts.append({
                "package": item["package"],
                "version": item["version"],
                "architecture": item["architecture"],
                "artifactSha256": digest,
                "publisher": item["publisher"],
                "publisherKeySha256": (
                    verified["publisherKeySha256"]
                ),
                "path": str(
                    (directory / "package.npkg")
                    .relative_to(working)
                ),
                "signature": str(
                    (directory / "package.npkg.sig")
                    .relative_to(working)
                ),
                "publicKey": str(
                    (directory / "publisher.pem")
                    .relative_to(working)
                ),
            })

        for directory in artifact_root.iterdir():
            if directory not in retained:
                shutil.rmtree(directory)

        receipt = {
            "formatVersion": 1,
            "transaction": transaction_id,
            "state": "staged",
            "publisherPolicyVerified": trust_policy is not None,
            "plan": plan,
            "artifacts": artifacts,
            "installationAuthorized": False,
        }

        receipt["receiptSha256"] = hashlib.sha256(
            canonical_json(receipt)
        ).hexdigest()

        receipt_path = working / "receipt.json"

        with receipt_path.open("x") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        for directory in retained:
            for path in directory.iterdir():
                sync_file(path)

            sync_directory(directory)

        sync_directory(artifact_root)
        sync_directory(working)

        if destination.exists() or destination.is_symlink():
            raise StagingError(
                "Transaction identity collision."
            )

        os.rename(working, destination)
        sync_directory(staging_root)

        return {
            **receipt,
            "directory": str(destination),
        }

    finally:
        if working.exists():
            shutil.rmtree(working)
