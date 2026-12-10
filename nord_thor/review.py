"""Independent staged transaction revalidation."""

import hashlib
import hmac
import json
import re
import tempfile

from pathlib import Path

from .authentication import (
    copy_bounded,
    verify_package,
)

from .package import SHA256, unique_object

from .resolver import (
    package_identity,
    resolve_dependencies,
)

from .staging import (
    MAX_TRANSACTION_PACKAGES,
    canonical_json,
    validate_staging_root,
)


MAX_RECEIPT_SIZE = 16 * 1024 * 1024

TRANSACTION_ID = re.compile(
    r"transaction-[a-f0-9]{32}"
)

ARTIFACT_PATH = re.compile(
    r"artifacts/([0-9]{1,2})/package\.npkg"
)


class ReviewError(ValueError):
    pass


def read_receipt(directory):
    """Read and verify a bounded transaction receipt."""

    with tempfile.TemporaryDirectory(
        prefix="thor-review-"
    ) as temporary:

        snapshot = Path(temporary) / "receipt.json"

        copy_bounded(
            directory / "receipt.json",
            snapshot,
            MAX_RECEIPT_SIZE,
        )

        receipt = json.loads(
            snapshot.read_bytes(),
            object_pairs_hook=unique_object,
        )

    if (
        not isinstance(receipt, dict)
        or set(receipt) != {
            "formatVersion",
            "transaction",
            "state",
            "publisherPolicyVerified",
            "plan",
            "artifacts",
            "installationAuthorized",
            "receiptSha256",
        }
        or type(receipt["formatVersion"]) is not int
        or receipt["formatVersion"] != 1
        or receipt["transaction"] != directory.name
        or receipt["state"] != "staged"
        or receipt["installationAuthorized"] is not False
    ):
        raise ReviewError("Invalid transaction receipt.")

    recorded = receipt["receiptSha256"]

    unsigned = {
        key: value
        for key, value in receipt.items()
        if key != "receiptSha256"
    }

    measured = hashlib.sha256(
        canonical_json(unsigned)
    ).hexdigest()

    if (
        not isinstance(recorded, str)
        or not SHA256.fullmatch(recorded)
        or not hmac.compare_digest(recorded, measured)
    ):
        raise ReviewError("Transaction receipt mismatch.")

    return receipt


def review_transaction(
    staging_root,
    transaction,
    inventory,
    trust_policy,
    architecture,
    *,
    approved_digest=None,
):
    """Independently revalidate a staged transaction.

    A matching approval digest binds reviewed content to
    a prior decision. It does not establish the authority
    of the person or service supplying that decision.

    This function never installs software.
    """

    if (
        not isinstance(transaction, str)
        or not TRANSACTION_ID.fullmatch(transaction)
    ):
        raise ReviewError("Invalid transaction identity.")

    staging_root = Path(staging_root).absolute()

    validate_staging_root(staging_root)

    directory = staging_root / transaction

    validate_staging_root(directory)

    receipt = read_receipt(directory)

    digest = receipt["receiptSha256"]

    if approved_digest is not None and (
        not isinstance(approved_digest, str)
        or not SHA256.fullmatch(approved_digest)
        or not hmac.compare_digest(
            approved_digest, digest
        )
    ):
        raise ReviewError(
            "Transaction differs from approved content."
        )

    if receipt["publisherPolicyVerified"] is not True:
        raise ReviewError(
            "Transaction was not staged with publisher trust."
        )

    plan = receipt["plan"]
    artifacts = receipt["artifacts"]

    if (
        not isinstance(plan, dict)
        or not isinstance(plan.get("packages"), list)
        or not isinstance(artifacts, list)
        or len(artifacts) > MAX_TRANSACTION_PACKAGES
    ):
        raise ReviewError("Invalid transaction plan.")

    installed = inventory.installed()

    installed_by_identity = {
        package_identity(record["manifest"]): record
        for record in installed
    }

    reused = {}

    for item in plan["packages"]:
        if (
            not isinstance(item, dict)
            or item.get("action") not in ("install", "reuse")
        ):
            raise ReviewError("Invalid package action.")

        if item["action"] != "reuse":
            continue

        identity = tuple(
            item.get(field)
            for field in (
                "package", "version", "architecture"
            )
        )

        if not all(isinstance(value, str) for value in identity):
            raise ReviewError("Invalid reused package identity.")

        record = installed_by_identity.get(identity)

        if (
            record is None
            or record["artifactSha256"]
            != item.get("artifactSha256")
        ):
            raise ReviewError(
                "Installed dependency no longer matches plan."
            )

        if "publisherKeySha256" not in record:
            raise ReviewError(
                "Installed dependency lacks publisher provenance."
            )

        trust_policy.require_installed(record)

        reused[identity] = record

    artifact_root = directory / "artifacts"

    validate_staging_root(artifact_root)

    records = {}
    seen_paths = set()

    for artifact in artifacts:
        if (
            not isinstance(artifact, dict)
            or set(artifact) != {
                "package",
                "version",
                "architecture",
                "artifactSha256",
                "publisher",
                "publisherKeySha256",
                "path",
                "signature",
                "publicKey",
            }
        ):
            raise ReviewError("Invalid artifact record.")

        path = artifact["path"]

        if not isinstance(path, str):
            raise ReviewError("Invalid artifact path.")

        match = ARTIFACT_PATH.fullmatch(path)

        if match is None:
            raise ReviewError("Invalid artifact path.")

        index = match.group(1)

        if (
            str(int(index)) != index
            or int(index) >= MAX_TRANSACTION_PACKAGES
            or index in seen_paths
        ):
            raise ReviewError("Invalid artifact directory.")

        seen_paths.add(index)

        relative = f"artifacts/{index}"

        if (
            artifact["signature"]
            != f"{relative}/package.npkg.sig"
            or artifact["publicKey"]
            != f"{relative}/publisher.pem"
        ):
            raise ReviewError("Invalid authentication paths.")

        bundle = artifact_root / index

        validate_staging_root(bundle)

        verified = verify_package(
            bundle / "package.npkg",
            bundle / "package.npkg.sig",
            bundle / "publisher.pem",
            artifact["publisher"],
            architecture,
        )

        verified = trust_policy.require(verified)

        manifest = verified["manifest"]
        identity = package_identity(manifest)

        expected = (
            artifact["package"],
            artifact["version"],
            artifact["architecture"],
        )

        if (
            identity != expected
            or verified["artifactSha256"]
            != artifact["artifactSha256"]
            or verified["publisherKeySha256"]
            != artifact["publisherKeySha256"]
            or identity in records
        ):
            raise ReviewError(
                "Staged artifact differs from receipt."
            )

        records[identity] = verified

    root = plan.get("root")

    if (
        not isinstance(root, dict)
        or set(root) != {
            "package", "version", "architecture"
        }
        or not all(
            isinstance(value, str)
            for value in root.values()
        )
    ):
        raise ReviewError("Invalid root package.")

    root_identity = (
        root["package"],
        root["version"],
        root["architecture"],
    )

    root_record = records.get(
        root_identity,
        reused.get(root_identity),
    )

    if root_record is None:
        raise ReviewError("Missing root artifact.")

    rebuilt = resolve_dependencies(
        root_record,
        [
            record
            for identity, record in records.items()
            if identity != root_identity
        ],
        installed,
        architecture,
        allow_committed_root=root_identity in reused,
    )

    if canonical_json(rebuilt) != canonical_json(plan):
        raise ReviewError(
            "Transaction dependency plan has changed."
        )

    expected_artifacts = [
        (
            item["package"],
            item["version"],
            item["architecture"],
        )
        for item in rebuilt["packages"]
        if item["action"] == "install"
    ]

    if expected_artifacts != list(records):
        raise ReviewError(
            "Transaction artifact inventory mismatch."
        )

    return {
        "transaction": transaction,
        "receiptSha256": digest,
        "state": "reviewed",
        "plan": rebuilt,
        "publisherPolicyVerified": True,
        "transactionRevalidated": True,
        "reusedPackagesPolicyVerified": len(reused),
        "requiresInstalledPayloadVerification": bool(reused),
        "approvalDigestMatched": (
            approved_digest is not None
        ),
        "installationAuthorized": False,
    }
