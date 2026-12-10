"""Protected NordOS publisher trust policy."""

import json
import os
import stat

from pathlib import Path

from .package import (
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


class PublisherTrustPolicy:

    def __init__(self, document):
        if (
            not isinstance(document, dict)
            or set(document) != {
                "formatVersion", "publishers"
            }
            or type(document["formatVersion"]) is not int
            or document["formatVersion"] != 1
            or not isinstance(document["publishers"], dict)
        ):
            raise TrustError("Invalid publisher trust policy.")

        self._publishers = {}

        package_owners = set()
        application_owners = set()

        for publisher, entry in document["publishers"].items():

            if (
                not valid_identifier(publisher)
                or not isinstance(entry, dict)
                or set(entry) != {
                    "keys", "packages", "applications"
                }
            ):
                raise TrustError("Invalid publisher entry.")

            keys = entry["keys"]

            if (
                not isinstance(keys, list)
                or not keys
                or not all(
                    isinstance(key, str)
                    and SHA256.fullmatch(key)
                    for key in keys
                )
                or len(keys) != len(set(keys))
            ):
                raise TrustError("Invalid publisher keys.")

            for field in ("packages", "applications"):
                identities = entry[field]

                if (
                    not isinstance(identities, list)
                    or not all(
                        valid_identifier(identity)
                        for identity in identities
                    )
                    or len(identities) != len(set(identities))
                ):
                    raise TrustError(
                        "Invalid trusted identities."
                    )

            packages = frozenset(entry["packages"])
            applications = frozenset(entry["applications"])

            if (
                packages & package_owners
                or applications & application_owners
            ):
                raise TrustError(
                    "Conflicting publisher ownership."
                )

            package_owners.update(packages)
            application_owners.update(applications)

            self._publishers[publisher] = {
                "keys": frozenset(keys),
                "packages": packages,
                "applications": applications,
            }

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

    def _require_identity(self, record):
        manifest = validate_manifest(
            record.get("manifest")
        )

        publisher = manifest["publisher"]

        if publisher not in self._publishers:
            raise TrustError("Untrusted publisher.")

        policy = self._publishers[publisher]
        fingerprint = record.get("publisherKeySha256")

        if (
            not isinstance(fingerprint, str)
            or fingerprint not in policy["keys"]
        ):
            raise TrustError("Untrusted publisher key.")

        if manifest["package"] not in policy["packages"]:
            raise TrustError(
                "Publisher does not own package identity."
            )

        if not set(manifest["applications"]).issubset(
            policy["applications"]
        ):
            raise TrustError(
                "Publisher does not own application identity."
            )



def validate_protection(information, owner):
    if (
        information.st_uid not in (0, owner)
        or information.st_mode & 0o022
    ):
        raise TrustError(
            "Unprotected publisher trust location."
        )


def load_policy(path, *, owner=0):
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

    return PublisherTrustPolicy(
        json.loads(
            content,
            object_pairs_hook=unique_object,
        )
    )


def load_system_policy():
    """Load the system-owned production trust policy."""

    return load_policy(SYSTEM_TRUST_PATH)
