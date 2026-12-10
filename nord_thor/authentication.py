"""Publisher authentication for native Nord packages."""

import hashlib
import os
import stat
import subprocess
import tempfile

from pathlib import Path

from .package import (
    PackageError,
    MAX_PAYLOAD_SIZE,
    inspect_package,
    valid_identifier,
)


SIGNATURE_DOMAIN = b"NordThor-NPKG-Signature-v1\x00"

MAX_ARCHIVE_SIZE = MAX_PAYLOAD_SIZE + 32 * 1024 * 1024
MAX_PUBLIC_KEY_SIZE = 16384

ED25519_SIGNATURE_SIZE = 64

# DER SubjectPublicKeyInfo prefix for an Ed25519 key.
ED25519_KEY_PREFIX = bytes.fromhex(
    "302a300506032b6570032100"
)


def signature_message(artifact_digest):
    """Bind a signature to Thor's package format."""

    return SIGNATURE_DOMAIN + bytes.fromhex(artifact_digest)


def copy_bounded(source, destination, limit):
    """Snapshot a regular file without following symlinks."""

    descriptor = os.open(
        source,
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC,
    )

    digest = hashlib.sha256()
    total = 0

    with os.fdopen(descriptor, "rb") as stream:
        information = os.fstat(stream.fileno())

        if (
            not stat.S_ISREG(information.st_mode)
            or information.st_size > limit
        ):
            raise PackageError(
                "Invalid authentication input."
            )

        with destination.open("xb") as output:
            while True:
                block = stream.read(1024 * 1024)

                if not block:
                    break

                total += len(block)

                if total > limit:
                    raise PackageError(
                        "Authentication input exceeds size limit."
                    )

                digest.update(block)
                output.write(block)

        if total != information.st_size:
            raise PackageError(
                "Authentication input changed during reading."
            )

    return digest.hexdigest()


def openssl(arguments):
    """Invoke the cryptographic backend without a shell."""

    try:
        return subprocess.run(
            ["/usr/bin/openssl", *arguments],
            capture_output=True,
            timeout=30,
            check=False,
        )

    except (OSError, subprocess.SubprocessError) as error:
        raise PackageError(
            "Cryptographic backend unavailable."
        ) from error


def verify_package(
    package,
    signature,
    public_key,
    trusted_publisher,
    architecture=None,
):
    """Authenticate a package against an explicit trust key.

    Authentication never grants installation authority.
    """

    package = Path(package)
    signature = Path(signature)
    public_key = Path(public_key)

    if package.suffix != ".npkg":
        raise PackageError("Expected a .npkg package.")

    if not valid_identifier(trusted_publisher):
        raise PackageError("Invalid trusted publisher.")

    with tempfile.TemporaryDirectory(
        prefix="thor-authentication-"
    ) as directory:

        root = Path(directory)

        snapshot = root / "package.npkg"
        signature_snapshot = root / "package.sig"
        key_snapshot = root / "publisher.pem"

        artifact_digest = copy_bounded(
            package,
            snapshot,
            MAX_ARCHIVE_SIZE,
        )

        copy_bounded(
            signature,
            signature_snapshot,
            ED25519_SIGNATURE_SIZE,
        )

        copy_bounded(
            public_key,
            key_snapshot,
            MAX_PUBLIC_KEY_SIZE,
        )

        if (
            signature_snapshot.stat().st_size
            != ED25519_SIGNATURE_SIZE
        ):
            raise PackageError("Invalid signature size.")

        key = openssl([
            "pkey",
            "-pubin",
            "-in", str(key_snapshot),
            "-outform", "DER",
        ])

        if (
            key.returncode != 0
            or not key.stdout.startswith(
                ED25519_KEY_PREFIX
            )
            or len(key.stdout)
            != len(ED25519_KEY_PREFIX) + 32
        ):
            raise PackageError(
                "Expected an Ed25519 public key."
            )

        canonical_key = root / "publisher.der"
        canonical_key.write_bytes(key.stdout)

        message = root / "message.bin"

        message.write_bytes(
            signature_message(artifact_digest)
        )

        verification = openssl([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform", "DER",
            "-inkey", str(canonical_key),
            "-rawin",
            "-in", str(message),
            "-sigfile", str(signature_snapshot),
        ])

        if verification.returncode != 0:
            raise PackageError(
                "Package signature verification failed."
            )

        # Inspect the exact snapshot that was authenticated.
        result = inspect_package(
            snapshot,
            architecture,
        )

        if (
            result["manifest"]["publisher"]
            != trusted_publisher
        ):
            raise PackageError(
                "Package publisher does not match trust policy."
            )

        result.update({
            "artifactSha256": artifact_digest,
            "publisherKeySha256": hashlib.sha256(
                key.stdout
            ).hexdigest(),
            "signatureAlgorithm": "Ed25519",
            "authenticated": True,
            "installationAuthorized": False,
        })

        return result
