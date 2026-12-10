"""Prepare verified package payloads without activating them."""

import json
import os
import shutil
import tarfile
import tempfile

from pathlib import Path

from .authentication import (
    MAX_ARCHIVE_SIZE,
    MAX_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
    copy_bounded,
    verify_package,
)

from .review import (
    read_receipt,
    review_transaction,
)

from .staging import (
    MAX_TRANSACTION_BYTES,
    sync_directory,
    sync_file,
    validate_staging_root,
)


class PreparationError(ValueError):
    pass


def extract_verified_payload(archive_path, destination):
    """Extract an already verified, privately retained archive.

    Never restore archive ownership or privileged permissions.
    """

    destination.mkdir(mode=0o755)

    with tarfile.open(archive_path, "r:") as archive:
        for member in archive:
            if not member.name.startswith("payload/"):
                continue

            relative = member.name.removeprefix("payload/")
            parts = relative.split("/")

            if (
                not relative
                or any(
                    part in ("", ".", "..")
                    for part in parts
                )
            ):
                raise PreparationError(
                    "Invalid payload path."
                )

            target = destination.joinpath(*parts)

            if member.isdir():
                target.mkdir(
                    parents=True,
                    exist_ok=True,
                    mode=0o755,
                )

                continue

            if not member.isfile() or member.issparse():
                raise PreparationError(
                    "Unsupported payload entry."
                )

            target.parent.mkdir(
                parents=True,
                exist_ok=True,
                mode=0o755,
            )

            with archive.extractfile(member) as source:
                with target.open("xb") as output:
                    shutil.copyfileobj(source, output)

                    if output.tell() != member.size:
                        raise PreparationError(
                            "Incomplete payload extraction."
                        )

                    mode = (
                        0o555
                        if member.mode & 0o111
                        else 0o444
                    )

                    os.fchmod(output.fileno(), mode)

                    output.flush()
                    os.fsync(output.fileno())


def prepare_transaction(
    staging_root,
    transaction,
    inventory,
    trust_policy,
    architecture,
    preparation_root,
    *,
    approved_digest,
):
    """Materialize a reviewed transaction in a private store.

    This development interface does not grant installation
    authority or activate packages in Application Space.
    """

    if approved_digest is None:
        raise PreparationError(
            "A reviewed transaction digest is required."
        )

    preparation_root = Path(preparation_root).absolute()

    validate_staging_root(preparation_root)

    reviewed = review_transaction(
        staging_root,
        transaction,
        inventory,
        trust_policy,
        architecture,
        approved_digest=approved_digest,
    )

    source = Path(staging_root).absolute() / transaction
    receipt = read_receipt(source)

    if (
        receipt["receiptSha256"]
        != reviewed["receiptSha256"]
    ):
        raise PreparationError(
            "Transaction changed after review."
        )

    destination = preparation_root / transaction

    if destination.exists() or destination.is_symlink():
        raise PreparationError(
            "Prepared transaction already exists."
        )

    working = Path(tempfile.mkdtemp(
        prefix=".preparing-",
        dir=preparation_root,
    ))

    try:
        packages = working / "packages"
        packages.mkdir(mode=0o700)

        prepared = []
        total = 0

        for artifact in receipt["artifacts"]:
            digest = artifact["artifactSha256"]

            package_root = packages / digest
            package_root.mkdir(mode=0o700)

            archive = package_root / "package.npkg"
            signature = package_root / "package.npkg.sig"
            key = package_root / "publisher.pem"

            measured = copy_bounded(
                source / artifact["path"],
                archive,
                min(
                    MAX_ARCHIVE_SIZE,
                    MAX_TRANSACTION_BYTES - total,
                ),
            )

            total += archive.stat().st_size

            if measured != digest:
                raise PreparationError(
                    "Artifact changed after review."
                )

            copy_bounded(
                source / artifact["signature"],
                signature,
                ED25519_SIGNATURE_SIZE,
            )

            copy_bounded(
                source / artifact["publicKey"],
                key,
                MAX_PUBLIC_KEY_SIZE,
            )

            verified = trust_policy.require(
                verify_package(
                    archive,
                    signature,
                    key,
                    artifact["publisher"],
                    architecture,
                )
            )

            if (
                verified["artifactSha256"] != digest
                or verified["publisherKeySha256"]
                != artifact["publisherKeySha256"]
            ):
                raise PreparationError(
                    "Prepared artifact identity mismatch."
                )

            for path in (archive, signature, key):
                path.chmod(0o444)
                sync_file(path)

            extract_verified_payload(
                archive,
                package_root / "payload",
            )

            prepared.append({
                "manifest": verified["manifest"],
                "artifactSha256": digest,
                "publisherKeySha256": (
                    verified["publisherKeySha256"]
                ),
                "directory": f"packages/{digest}",
            })

        result = {
            "formatVersion": 1,
            "transaction": transaction,
            "state": "prepared",
            "receiptSha256": reviewed["receiptSha256"],
            "plan": reviewed["plan"],
            "packages": prepared,
            "approvalDigestMatched": True,
            "requiresInstalledPayloadVerification": (
                reviewed[
                    "requiresInstalledPayloadVerification"
                ]
            ),
            "installationAuthorized": False,
            "activated": False,
        }

        with (working / "receipt.json").open("x") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        for directory, _, _ in os.walk(
            working,
            topdown=False,
        ):
            sync_directory(directory)

        if destination.exists() or destination.is_symlink():
            raise PreparationError(
                "Prepared transaction already exists."
            )

        os.rename(working, destination)
        sync_directory(preparation_root)

        return {
            **result,
            "directory": str(destination),
        }

    finally:
        if working.exists():
            shutil.rmtree(working)
