"""Read-only native application removal review."""

from .approval import authorize
from .package import valid_identifier, valid_version
from .resolver import package_identity


class RemovalError(ValueError):
    pass


def review_removal(
    inventory,
    package,
    version,
    architecture,
):
    """Identify the exact installed package eligible for removal."""

    if not valid_identifier(package):
        raise RemovalError("Invalid package identity.")

    if not valid_version(version):
        raise RemovalError("Invalid package version.")

    if architecture != "x86_64":
        raise RemovalError("Unsupported architecture.")

    records = inventory.installed()
    identity = (package, version, architecture)

    matches = [
        record
        for record in records
        if package_identity(record["manifest"]) == identity
    ]

    if len(matches) != 1:
        raise RemovalError("Package is not installed.")

    target = matches[0]
    manifest = target["manifest"]

    if (
        manifest["type"] != "application"
        or len(manifest["applications"]) != 1
        or manifest["dependencies"]
    ):
        raise RemovalError(
            "Initial removal supports standalone applications only."
        )

    application = manifest["applications"][0]

    for record in records:
        other = record["manifest"]

        if package_identity(other) == identity:
            continue

        if other["dependencies"].get(package) == version:
            raise RemovalError(
                f"Package required by {other['package']}."
            )

        if application in other["applications"]:
            raise RemovalError(
                "Ambiguous application package ownership."
            )

    return {
        "operation": "remove",
        "package": package,
        "version": version,
        "architecture": architecture,
        "application": application,
        "publisher": manifest["publisher"],
        "artifactSha256": target["artifactSha256"],
        "publisherKeySha256": target.get("publisherKeySha256"),
        "preserveUserData": True,
    }


def authorize_removal(
    inventory,
    package,
    version,
    architecture,
    provider,
):
    """Authorize an exact removal review without modifying state.

    The caller must independently establish administrative
    authority and hold the appropriate transaction locks.
    """

    identity = (package, version, architecture)

    review = review_removal(inventory, *identity)

    if not authorize(review, "remove", provider):
        raise RemovalError("Package removal denied.")

    if review_removal(inventory, *identity) != review:
        raise RemovalError(
            "Removal target changed after authorization."
        )

    return review
