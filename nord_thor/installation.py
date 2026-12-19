"""Transactional installation into an isolated development store."""

import fcntl
import hashlib
import os
import stat
import tempfile

from contextlib import closing, contextmanager
from pathlib import Path

from .authentication import verify_package
from .inventory import PackageInventory
from .package import SHA256
from .preparation import (
    extract_verified_payload,
    prepare_transaction,
)
from .review import review_transaction
from .resolver import package_identity
from .staging import (
    canonical_json,
    sync_directory,
    validate_staging_root,
)


class InstallationError(ValueError):
    pass


PENDING_TRANSACTIONS = (
    "removal-pending",
    "reclamation-pending",
)


def require_no_pending_transactions(store):
    """Reject package mutations until interrupted work is recovered."""

    for name in PENDING_TRANSACTIONS:
        if os.path.lexists(store / name):
            raise InstallationError(
                f"Interrupted transaction requires recovery: {name}"
            )


@contextmanager
def installation_lock(root):
    descriptor = os.open(
        root / "installation.lock",
        os.O_CREAT
        | os.O_RDWR
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC,
        0o600,
    )

    try:
        information = os.fstat(descriptor)

        if (
            not stat.S_ISREG(information.st_mode)
            or information.st_uid != os.geteuid()
            or information.st_nlink != 1
            or information.st_mode & 0o077
        ):
            raise InstallationError(
                "Invalid installation lock."
            )

        fcntl.flock(descriptor, fcntl.LOCK_EX)

        yield

    finally:
        os.close(descriptor)


def payload_inventory(root):
    """Measure installed payload contents and permissions."""

    entries = {}

    def visit(path):
        information = path.lstat()

        if information.st_uid != os.geteuid():
            raise InstallationError(
                "Invalid payload ownership."
            )

        relative = str(path.relative_to(root))
        mode = stat.S_IMODE(information.st_mode)

        if stat.S_ISDIR(information.st_mode):
            if mode & 0o7022:
                raise InstallationError(
                    "Unsafe directory permissions."
                )

            entries[relative] = ("directory",)

            for child in sorted(path.iterdir()):
                visit(child)

        elif stat.S_ISREG(information.st_mode):
            if (
                mode not in (0o444, 0o555)
                or information.st_nlink != 1
            ):
                raise InstallationError(
                    "Invalid installed file permissions."
                )

            with path.open("rb") as stream:
                digest = hashlib.file_digest(
                    stream, "sha256"
                ).hexdigest()

            entries[relative] = (
                "file",
                mode,
                information.st_size,
                digest,
            )

        else:
            raise InstallationError(
                "Unsupported installed payload entry."
            )

    visit(root)

    return entries


def verify_object(
    directory,
    record,
    trust_policy,
    architecture,
    scratch,
):
    """Verify a retained artifact and its materialized payload."""

    validate_staging_root(directory)

    if set(path.name for path in directory.iterdir()) != {
        "package.npkg",
        "package.npkg.sig",
        "publisher.pem",
        "payload",
    }:
        raise InstallationError(
            "Unexpected installed package contents."
        )

    verified = trust_policy.require(
        verify_package(
            directory / "package.npkg",
            directory / "package.npkg.sig",
            directory / "publisher.pem",
            record["manifest"]["publisher"],
            architecture,
        )
    )

    for field in (
        "manifest",
        "artifactSha256",
        "publisherKeySha256",
    ):
        if verified.get(field) != record.get(field):
            raise InstallationError(
                "Installed artifact provenance mismatch."
            )

    with tempfile.TemporaryDirectory(
        prefix="payload-verification-",
        dir=scratch,
    ) as temporary:

        expected = Path(temporary) / "payload"

        extract_verified_payload(
            directory / "package.npkg",
            expected,
        )

        if (
            payload_inventory(directory / "payload")
            != payload_inventory(expected)
        ):
            raise InstallationError(
                "Installed payload integrity mismatch."
            )

    return verified


def commit_transaction(
    staging_root,
    transaction,
    store,
    trust_policy,
    architecture,
    *,
    approve,
):
    """Commit a transaction into an isolated development store.

    The approval callback represents a trusted development
    caller, not an authenticated production authority.

    Never use this interface as a privileged system service.
    """

    if os.geteuid() == 0:
        raise InstallationError(
            "Development installation must not run as root."
        )

    return _commit_transaction(
        staging_root,
        transaction,
        store,
        trust_policy,
        architecture,
        approve=approve,
    )


def _commit_transaction(
    staging_root,
    transaction,
    store,
    trust_policy,
    architecture,
    *,
    approve,
    validate_payload=None,
):
    """Internal transaction engine.

    Callers must establish their own authority and
    protected storage before entering this function.
    """

    store = Path(store).absolute()

    validate_staging_root(store)

    inventory = PackageInventory(
        store / "inventory.sqlite3"
    )

    information = inventory.path.lstat()

    if (
        not stat.S_ISREG(information.st_mode)
        or information.st_uid != os.geteuid()
        or information.st_nlink != 1
        or information.st_mode & 0o077
    ):
        raise InstallationError(
            "Invalid development inventory."
        )

    objects = store / "objects"
    objects.mkdir(mode=0o700, exist_ok=True)

    validate_staging_root(objects)

    with installation_lock(store):
        require_no_pending_transactions(store)

        with closing(
            inventory.connect(writable=True)
        ) as database, database:

            # Serialize inventory changes through commit.
            database.execute("BEGIN IMMEDIATE")

            reviewed = review_transaction(
                staging_root,
                transaction,
                inventory,
                trust_policy,
                architecture,
            )

            # Approval is bound to the independently
            # reviewed transaction digest.
            digest = reviewed["receiptSha256"]

            if approve(reviewed) is not True:
                raise InstallationError(
                    "Installation approval denied."
                )

            with tempfile.TemporaryDirectory(
                prefix=".installing-",
                dir=store,
            ) as temporary:

                scratch = Path(temporary)

                prepared = prepare_transaction(
                    staging_root,
                    transaction,
                    inventory,
                    trust_policy,
                    architecture,
                    scratch,
                    approved_digest=digest,
                )

                prepared_root = Path(
                    prepared["directory"]
                )

                installed = {
                    package_identity(record["manifest"]): record
                    for record in inventory.installed()
                }

                # Verify every reused dependency before
                # introducing any new installed records.
                for item in prepared["plan"]["packages"]:
                    if item["action"] != "reuse":
                        continue

                    identity = (
                        item["package"],
                        item["version"],
                        item["architecture"],
                    )

                    record = installed[identity]

                    verify_object(
                        objects / record["artifactSha256"],
                        record,
                        trust_policy,
                        architecture,
                        scratch,
                    )

                    if validate_payload is not None:
                        validate_payload(record, objects / record["artifactSha256"] / "payload")

                for record in prepared["packages"]:
                    artifact = record["artifactSha256"]

                    if not SHA256.fullmatch(artifact):
                        raise InstallationError(
                            "Invalid artifact identity."
                        )

                    source = (
                        prepared_root / record["directory"]
                    )

                    destination = objects / artifact

                    verify_object(
                        source,
                        record,
                        trust_policy,
                        architecture,
                        scratch,
                    )

                    if validate_payload is not None:
                        validate_payload(record, source / "payload")

                    if (
                        destination.exists()
                        or destination.is_symlink()
                    ):
                        # A previous interrupted transaction
                        # may have left an unindexed object.
                        verify_object(
                            destination,
                            record,
                            trust_policy,
                            architecture,
                            scratch,
                        )
                    else:
                        os.rename(source, destination)

                    sync_directory(objects)

                    manifest = record["manifest"]

                    database.execute("""
                        INSERT INTO packages (
                            package,
                            version,
                            architecture,
                            manifest,
                            artifact_sha256,
                            publisher_key_sha256
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        *package_identity(manifest),
                        canonical_json(manifest).decode(),
                        artifact,
                        record["publisherKeySha256"],
                    ))

                result = {
                    "transaction": transaction,
                    "receiptSha256": digest,
                    "state": "committed",
                    "scope": "development-store",
                    "installedCount": len(
                        prepared["packages"]
                    ),
                    "reuseCount": prepared["plan"]["reuseCount"],
                    "developmentApprovalGranted": True,
                    "installationAuthorized": False,
                    "activated": False,
                }

        # The database transaction has committed successfully.
        return result
