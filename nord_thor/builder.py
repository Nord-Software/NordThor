"""Native NordOS package construction and publisher signing."""

import io
import json
import os
import stat
import tarfile
import tempfile

from pathlib import Path

from .authentication import (
    MAX_ARCHIVE_SIZE,
    copy_bounded,
    openssl,
    signature_message,
    verify_package,
)

from .package import (
    MAX_METADATA,
    MAX_ENTRIES,
    MAX_FILE_SIZE,
    MAX_PAYLOAD_SIZE,
    PackageError,
    inspect_package,
    unique_object,
    validate_manifest,
)

from .staging import (
    canonical_json,
    sync_directory,
    sync_file,
)


class BuildError(ValueError):
    pass


def load_manifest(path):
    with Path(path).open("rb") as stream:
        content = stream.read(MAX_METADATA + 1)

    if len(content) > MAX_METADATA:
        raise BuildError("Manifest size limit exceeded.")

    return validate_manifest(
        json.loads(
            content,
            object_pairs_hook=unique_object,
        )
    )


def archive_entry(name, mode, size=0, directory=False):
    """Normalize archive metadata for reproducible builds."""

    member = tarfile.TarInfo(name)

    member.mode = mode
    member.size = size
    member.uid = 0
    member.gid = 0
    member.uname = ""
    member.gname = ""
    member.mtime = 0

    if directory:
        member.type = tarfile.DIRTYPE

    return member


def add_metadata(archive, name, value):
    content = canonical_json(value)

    if len(content) > MAX_METADATA:
        raise BuildError("Package metadata size limit exceeded.")

    archive.addfile(
        archive_entry(name, 0o644, len(content)),
        io.BytesIO(content),
    )


def publish_artifact(source, destination):
    """Publish a complete artifact without overwriting files."""

    sync_file(source)

    # Hard-link publication is atomic and refuses replacement.
    os.link(source, destination)

    sync_directory(destination.parent)


def build_package(manifest, payload, output):
    """Construct a deterministic native package archive."""

    validate_manifest(manifest)

    payload = Path(payload).absolute()
    output = Path(output).absolute()

    if output.suffix != ".npkg":
        raise BuildError("Output must use the .npkg extension.")

    if not stat.S_ISDIR(payload.lstat().st_mode):
        raise BuildError("Expected a regular payload directory.")

    if output.resolve().is_relative_to(payload.resolve()):
        raise BuildError(
            "Package output cannot be inside its payload."
        )

    if output.exists() or output.is_symlink():
        raise FileExistsError(output)

    checksums = {}
    total = 0
    entries = 2

    with tempfile.TemporaryDirectory(
        prefix=".thor-build-",
        dir=output.parent,
    ) as temporary:

        scratch = Path(temporary)
        candidate = scratch / "package.npkg"
        snapshot = scratch / "file.snapshot"

        with tarfile.open(
            candidate,
            "w",
            format=tarfile.USTAR_FORMAT,
        ) as archive:

            add_metadata(
                archive,
                "manifest.json",
                manifest,
            )

            for directory, children, files in os.walk(
                payload,
                followlinks=False,
            ):
                directory = Path(directory)

                children.sort()
                files.sort()

                for name in children:
                    source = directory / name
                    information = source.lstat()

                    if not stat.S_ISDIR(information.st_mode):
                        raise BuildError(
                            "Unsupported payload directory."
                        )

                    entries += 1

                    if entries > MAX_ENTRIES:
                        raise BuildError(
                            "Package entry limit exceeded."
                        )

                    relative = (
                        "payload/"
                        + source.relative_to(payload).as_posix()
                    )

                    archive.addfile(
                        archive_entry(
                            relative,
                            0o755,
                            directory=True,
                        )
                    )

                for name in files:
                    source = directory / name
                    information = source.lstat()

                    if (
                        not stat.S_ISREG(information.st_mode)
                        or information.st_mode & 0o7000
                    ):
                        raise BuildError(
                            "Unsupported payload file."
                        )

                    entries += 1

                    if entries > MAX_ENTRIES:
                        raise BuildError(
                            "Package entry limit exceeded."
                        )

                    digest = copy_bounded(
                        source,
                        snapshot,
                        min(
                            MAX_FILE_SIZE,
                            MAX_PAYLOAD_SIZE - total,
                        ),
                    )

                    try:
                        size = snapshot.stat().st_size
                        total += size

                        relative = (
                            "payload/"
                            + source.relative_to(payload).as_posix()
                        )

                        mode = (
                            0o755
                            if information.st_mode & 0o111
                            else 0o644
                        )

                        with snapshot.open("rb") as stream:
                            archive.addfile(
                                archive_entry(
                                    relative,
                                    mode,
                                    size,
                                ),
                                stream,
                            )

                        checksums[relative] = digest

                    finally:
                        snapshot.unlink()

            add_metadata(
                archive,
                "checksums.json",
                checksums,
            )

        # Validate using the same inspector as consumers.
        result = inspect_package(candidate)

        if candidate.stat().st_size > MAX_ARCHIVE_SIZE:
            raise BuildError("Package archive size limit exceeded.")

        publish_artifact(candidate, output)

    return {
        **result,
        "artifact": str(output),
        "state": "built",
    }


def sign_package(package, private_key, output=None):
    """Create a detached Ed25519 package signature."""

    package = Path(package).absolute()
    private_key = Path(private_key).absolute()

    if package.suffix != ".npkg":
        raise BuildError("Expected a .npkg package.")

    output = (
        Path(output).absolute()
        if output is not None
        else Path(str(package) + ".sig")
    )

    if output.exists() or output.is_symlink():
        raise FileExistsError(output)

    with tempfile.TemporaryDirectory(
        prefix=".thor-sign-",
        dir=output.parent,
    ) as temporary:

        scratch = Path(temporary)

        snapshot = scratch / "package.npkg"
        signature = scratch / "package.npkg.sig"
        public_key = scratch / "publisher.pem"
        message = scratch / "message.bin"

        digest = copy_bounded(
            package,
            snapshot,
            MAX_ARCHIVE_SIZE,
        )

        inspected = inspect_package(snapshot)

        public = openssl([
            "pkey",
            "-in", str(private_key),
            "-passin", "pass:",
            "-pubout",
        ])

        if public.returncode != 0:
            raise BuildError(
                "Unable to load publisher signing key."
            )

        public_key.write_bytes(public.stdout)

        message.write_bytes(
            signature_message(digest)
        )

        signed = openssl([
            "pkeyutl",
            "-sign",
            "-inkey", str(private_key),
            "-passin", "pass:",
            "-rawin",
            "-in", str(message),
            "-out", str(signature),
        ])

        if signed.returncode != 0:
            raise BuildError(
                "Publisher signing failed."
            )

        # Independently verify the generated signature.
        verified = verify_package(
            snapshot,
            signature,
            public_key,
            inspected["manifest"]["publisher"],
        )

        if verified["artifactSha256"] != digest:
            raise BuildError("Signed artifact identity mismatch.")

        publish_artifact(signature, output)

    return {
        **verified,
        "artifact": str(package),
        "signature": str(output),
        "state": "signed",
    }
