"""Protected NordOS publisher trust policy."""

import json
import os
import stat

from pathlib import Path

from .package import (
    PACKAGE_TYPES,
    SHA256,
    unique_object,
    valid_identifier,
    validate_manifest,
)


SYSTEM_TRUST_PATH = Path(
    "/ApplicationSpace/NordOS/System/Resources/"
    "Thor/publisher-trust.json"
)

MAX_POLICY_SIZE = 1024 * 1024


class TrustError(ValueError):
    pass


def _grant(entry, *, legacy):
    fields = {"keys", "packages", "applications"}
    if not isinstance(entry, dict):
        raise TrustError("Invalid publisher entry.")
    if not legacy and "type" in entry:
        fields.add("type")
        if not isinstance(entry["type"], str) or entry["type"] not in PACKAGE_TYPES:
            raise TrustError("Invalid package type restriction.")
    if set(entry) != fields:
        raise TrustError("Invalid publisher entry.")

    keys = entry["keys"]
    if (
        not isinstance(keys, list) or not keys
        or not all(isinstance(key, str) and SHA256.fullmatch(key) for key in keys)
        or len(keys) != len(set(keys))
    ):
        raise TrustError("Invalid publisher keys.")

    for field in ("packages", "applications"):
        identities = entry[field]
        if (
            not isinstance(identities, list)
            or not all(valid_identifier(identity) for identity in identities)
            or len(identities) != len(set(identities))
        ):
            raise TrustError("Invalid trusted identities.")

    if "type" in entry and (
        not entry["packages"]
        or (entry["type"] == "application") != bool(entry["applications"])
    ):
        raise TrustError("Invalid identities for constrained package type.")
    return {
        "keys": frozenset(keys),
        "packages": frozenset(entry["packages"]),
        "applications": frozenset(entry["applications"]),
        "type": entry.get("type"),
    }


class PublisherTrustPolicy:
    """Each package belongs to exactly one grant. Grants are never combined."""

    def __init__(self, document):
        if (
            not isinstance(document, dict)
            or set(document) != {"formatVersion", "publishers"}
            or type(document["formatVersion"]) is not int
            or document["formatVersion"] not in (1, 2)
            or not isinstance(document["publishers"], dict)
        ):
            raise TrustError("Invalid publisher trust policy.")

        legacy = document["formatVersion"] == 1
        self._publishers = {}
        packages = set()
        applications = set()
        for publisher, entry in document["publishers"].items():
            if not valid_identifier(publisher) or not isinstance(entry, dict):
                raise TrustError("Invalid publisher entry.")
            if legacy:
                entries = [entry]
            elif set(entry) == {"grants"}:
                entries = entry["grants"]
            else:
                raise TrustError("Invalid publisher entry.")
            if not isinstance(entries, list) or not entries:
                raise TrustError("Expected publisher grants.")

            by_package = {}
            keys = set()
            for item in entries:
                grant = _grant(item, legacy=legacy)
                if (packages.intersection(grant["packages"])
                        or applications.intersection(grant["applications"])):
                    raise TrustError("Conflicting publisher ownership.")
                packages.update(grant["packages"])
                applications.update(grant["applications"])
                keys.update(grant["keys"])
                for package in grant["packages"]:
                    by_package[package] = grant
            self._publishers[publisher] = (keys, by_package)

    def require(self, record):
        """Require an authenticated artifact to meet trust policy."""

        if (
            not isinstance(record, dict)
            or record.get("authenticated") is not True
            or record.get("integrityVerified") is not True
        ):
            raise TrustError(
                "Package has not been authenticated."
            )

        self._require_identity(record)

        return {
            **record,
            "publisherPolicyVerified": True,
            "installationAuthorized": False,
        }

    def require_installed(self, record):
        """Evaluate recorded provenance from a trusted inventory.

        Does not independently authenticate installed files.
        """

        if not isinstance(record, dict):
            raise TrustError("Invalid installed package record.")

        digest = record.get("artifactSha256")

        if (
            not isinstance(digest, str)
            or not SHA256.fullmatch(digest)
        ):
            raise TrustError("Invalid installed artifact identity.")

        self._require_identity(record)

        return {
            **record,
            "publisherPolicyVerified": True,
            "installationAuthorized": False,
        }

    def require_library_grant(self, record):
        """A legacy publisher grant never implicitly authorizes shared code."""
        self._require_identity(record)
        manifest = record["manifest"]
        _, grants = self._publishers[manifest["publisher"]]
        if grants[manifest["package"]]["type"] != "library":
            raise TrustError("Protected dependencies need an explicit library grant.")

    def _require_identity(self, record):
        manifest = validate_manifest(
            record.get("manifest")
        )

        publisher = manifest["publisher"]

        if publisher not in self._publishers:
            raise TrustError("Untrusted publisher.")

        keys, by_package = self._publishers[publisher]
        fingerprint = record.get("publisherKeySha256")
        if not isinstance(fingerprint, str) or fingerprint not in keys:
            raise TrustError("Untrusted publisher key.")

        grant = by_package.get(manifest["package"])
        if grant is None:
            raise TrustError("Publisher does not own package identity.")
        if fingerprint not in grant["keys"]:
            raise TrustError("Key not authorized for this package.")
        if grant["type"] is not None and manifest["type"] != grant["type"]:
            raise TrustError("Unauthorized package type.")
        if not set(manifest["applications"]).issubset(grant["applications"]):
            raise TrustError("Publisher does not own application identity.")


def _document(content):
    if not isinstance(content, bytes) or len(content) > MAX_POLICY_SIZE:
        raise TrustError("Invalid trust policy size.")
    return json.loads(content, object_pairs_hook=unique_object)


def parse_policy(content):
    """Validate policy bytes. Only load_policy checks filesystem protection."""
    return PublisherTrustPolicy(_document(content))


def plan_application_grant(content, *, publisher, key, package, application):
    """Return candidate bytes only. Existing grants and ownership are immutable."""
    document = _document(content)
    PublisherTrustPolicy(document)
    if not valid_identifier(publisher):
        raise TrustError("Invalid publisher.")
    owners = document["publishers"]
    if document["formatVersion"] == 1:
        for name, entry in owners.items():
            owners[name] = {"grants": [entry]}
        document["formatVersion"] = 2
    owners.setdefault(publisher, {"grants": []})["grants"].append({
        "keys": [key],
        "packages": [package],
        "applications": [application],
        "type": "application",
    })
    # Ownership must remain disjoint even within one publisher.
    PublisherTrustPolicy(document)
    encoded = (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()
    if len(encoded) > MAX_POLICY_SIZE:
        raise TrustError("Trust policy exceeds size limit.")
    return encoded


def validate_protection(information, owner):
    if (
        information.st_uid not in (0, owner)
        or information.st_mode & 0o022
    ):
        raise TrustError(
            "Unprotected publisher trust location."
        )


def read_policy_bytes(path, *, owner=0):
    """Read a policy through protected filesystem components.

    The owner override is reserved for isolated development tests.
    Production policy must be system-owned.
    """

    path = Path(path)

    if (
        not path.is_absolute()
        or ".." in path.parts
        or len(path.parts) < 2
    ):
        raise TrustError("Invalid trust policy location.")

    directory_flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    descriptor = os.open("/", directory_flags)

    try:
        validate_protection(
            os.fstat(descriptor), owner
        )

        for component in path.parts[1:-1]:
            child = os.open(
                component,
                directory_flags,
                dir_fd=descriptor,
            )

            try:
                validate_protection(
                    os.fstat(child), owner
                )
            except Exception:
                os.close(child)
                raise

            os.close(descriptor)
            descriptor = child

        policy_fd = os.open(
            path.name,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
            dir_fd=descriptor,
        )

        with os.fdopen(policy_fd, "rb") as stream:
            information = os.fstat(stream.fileno())

            validate_protection(information, owner)

            if (
                not stat.S_ISREG(information.st_mode)
                or information.st_uid != owner
                or information.st_nlink != 1
                or information.st_size > MAX_POLICY_SIZE
            ):
                raise TrustError("Invalid publisher trust file.")

            content = stream.read(MAX_POLICY_SIZE + 1)

            if len(content) > MAX_POLICY_SIZE:
                raise TrustError("Trust policy exceeds size limit.")

            after = os.fstat(stream.fileno())

            if (
                len(content) != information.st_size
                or after.st_mtime_ns != information.st_mtime_ns
                or after.st_ctime_ns != information.st_ctime_ns
            ):
                raise TrustError(
                    "Trust policy changed during reading."
                )

    finally:
        os.close(descriptor)

    return content


def load_policy(path, *, owner=0):
    """Load and validate a protected policy, preserving version 1 semantics."""
    return parse_policy(read_policy_bytes(path, owner=owner))


def load_system_policy():
    """Load the system-owned production trust policy."""

    return load_policy(SYSTEM_TRUST_PATH)
