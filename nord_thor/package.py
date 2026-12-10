"""Native NordOS package inspection."""

import hashlib
import json
import re
import tarfile

from pathlib import Path, PurePosixPath

from . import PACKAGE_FORMAT_VERSION


MAX_METADATA = 1024 * 1024
MAX_FILE_SIZE = 256 * 1024 * 1024
MAX_PAYLOAD_SIZE = 1024 * 1024 * 1024
MAX_ENTRIES = 10000

IDENTIFIER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
)

VERSION = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}"
)

SHA256 = re.compile(r"[a-f0-9]{64}")

PACKAGE_TYPES = {
    "application",
    "library",
    "system",
    "subsystem",
}

ARCHITECTURES = {
    "x86_64",
    "aarch64",
    "all",
}


class PackageError(ValueError):
    pass


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise PackageError(
                f"Duplicate metadata field: {key}"
            )

        result[key] = value

    return result


def valid_identifier(value):
    return (
        isinstance(value, str)
        and IDENTIFIER.fullmatch(value) is not None
    )


def valid_version(value):
    return (
        isinstance(value, str)
        and VERSION.fullmatch(value) is not None
    )


def validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise PackageError("Invalid package manifest.")

    required = {
        "formatVersion",
        "package",
        "version",
        "publisher",
        "type",
        "architecture",
        "environment",
        "dependencies",
        "applications",
    }

    if set(manifest) != required:
        raise PackageError("Invalid manifest fields.")

    if (
        type(manifest["formatVersion"]) is not int
        or manifest["formatVersion"]
        != PACKAGE_FORMAT_VERSION
    ):
        raise PackageError("Unsupported package format.")

    for key in ("package", "publisher"):
        if not valid_identifier(manifest[key]):
            raise PackageError(f"Invalid {key} identity.")

    if not valid_version(manifest["version"]):
        raise PackageError("Invalid package version.")

    if (
        not isinstance(manifest["type"], str)
        or manifest["type"] not in PACKAGE_TYPES
    ):
        raise PackageError("Unsupported package type.")

    if (
        not isinstance(manifest["architecture"], str)
        or manifest["architecture"] not in ARCHITECTURES
    ):
        raise PackageError("Unsupported architecture.")

    if manifest["environment"] != "nordos":
        raise PackageError("Unsupported environment.")

    dependencies = manifest["dependencies"]

    if not isinstance(dependencies, dict):
        raise PackageError("Invalid dependency mapping.")

    for identity, version in dependencies.items():
        if (
            not valid_identifier(identity)
            or not valid_version(version)
            or identity == manifest["package"]
        ):
            raise PackageError("Invalid dependency.")

    applications = manifest["applications"]

    if (
        not isinstance(applications, list)
        or not all(
            valid_identifier(value)
            for value in applications
        )
        or len(applications) != len(set(applications))
    ):
        raise PackageError("Invalid application identities.")

    if manifest["type"] == "application":
        if not applications:
            raise PackageError(
                "Application package has no applications."
            )
    elif applications:
        raise PackageError(
            "Non-application package exposes applications."
        )

    return manifest


def read_json(archive, member):
    if (
        not member.isfile()
        or member.issparse()
        or member.size <= 0
        or member.size > MAX_METADATA
    ):
        raise PackageError("Invalid metadata entry.")

    with archive.extractfile(member) as stream:
        return json.loads(
            stream.read(),
            object_pairs_hook=unique_object,
        )


def hash_file(archive, member):
    checksum = hashlib.sha256()
    size = 0

    with archive.extractfile(member) as stream:
        while True:
            block = stream.read(1024 * 1024)

            if not block:
                break

            checksum.update(block)
            size += len(block)

    if size != member.size:
        raise PackageError("Incomplete payload file.")

    return checksum.hexdigest()


def inspect_package(path, architecture=None):
    """Inspect a package without extracting or executing it."""

    path = Path(path)

    if path.suffix != ".npkg":
        raise PackageError("Expected a .npkg package.")

    manifest = None
    checksums = None

    seen = set()
    files = {}
    directories = set()
    total = 0

    try:
        with tarfile.open(path, mode="r:") as archive:
            for index, member in enumerate(archive):
                if index >= MAX_ENTRIES:
                    raise PackageError(
                        "Archive entry limit exceeded."
                    )

                name = member.name
                relative = PurePosixPath(name)

                if (
                    relative.is_absolute()
                    or ".." in relative.parts
                    or str(relative) != name
                    or name in seen
                    or member.mode & 0o7000
                    or member.pax_headers
                ):
                    raise PackageError(
                        f"Unsafe archive entry: {name}"
                    )

                seen.add(name)

                if name == "manifest.json":
                    manifest = read_json(archive, member)
                    continue

                if name == "checksums.json":
                    checksums = read_json(archive, member)
                    continue

                if name == "payload" and member.isdir():
                    directories.add(name)
                    continue

                if not name.startswith("payload/"):
                    raise PackageError(
                        f"Unexpected entry: {name}"
                    )

                if member.isdir():
                    directories.add(name)
                    continue

                if (
                    not member.isfile()
                    or member.issparse()
                    or member.size < 0
                    or member.size > MAX_FILE_SIZE
                ):
                    raise PackageError(
                        f"Unsafe payload entry: {name}"
                    )

                total += member.size

                if total > MAX_PAYLOAD_SIZE:
                    raise PackageError(
                        "Package size limit exceeded."
                    )

                files[name] = hash_file(archive, member)

    except (tarfile.TarError, UnicodeError) as error:
        raise PackageError(
            "Malformed package archive."
        ) from error

    manifest = validate_manifest(manifest)

    if architecture is not None and (
        manifest["architecture"] not in (
            architecture, "all"
        )
    ):
        raise PackageError(
            "Incompatible package architecture."
        )

    if not files:
        raise PackageError("Empty package payload.")

    for name in set(files) | directories:
        if any(
            str(parent) in files
            for parent in PurePosixPath(name).parents
        ):
            raise PackageError(
                "Conflicting payload paths."
            )

    if not isinstance(checksums, dict):
        raise PackageError("Missing package checksums.")

    if set(checksums) != set(files):
        raise PackageError(
            "Checksum inventory does not match payload."
        )

    for name, checksum in checksums.items():
        if (
            not isinstance(checksum, str)
            or not SHA256.fullmatch(checksum)
            or checksum != files[name]
        ):
            raise PackageError(
                f"Payload checksum mismatch: {name}"
            )

    return {
        "manifest": manifest,
        "payloadFiles": len(files),
        "payloadBytes": total,
        "integrityVerified": True,
        "authenticated": False,
        "installationAuthorized": False,
    }
