"""Read-only discovery of unreferenced native dependencies."""

from .approval import authorize
from .package import validate_manifest, SHA256
from .removal import RemovalError
from .resolver import package_identity


def discover_orphans(inventory):
    """Identify library versions without installed dependents.

    This is a read-only inventory assessment, not authorization
    to delete package objects or application runtime files.
    """

    records = inventory.installed()
    identities = set()
    references = set()

    for record in records:
        manifest = record["manifest"]
        validate_manifest(manifest)

        identity = package_identity(manifest)

        if identity in identities:
            raise RemovalError("Duplicate installed identity.")

        identities.add(identity)

        artifact = record.get("artifactSha256")

        if not isinstance(artifact, str) or not SHA256.fullmatch(artifact):
            raise RemovalError("Invalid installed artifact identity.")

        references.update(manifest["dependencies"].items())

    candidates = []

    for record in records:
        manifest = record["manifest"]

        if manifest["type"] != "library":
            continue

        if manifest["environment"] != "nordos":
            continue

        if (manifest["package"], manifest["version"]) in references:
            continue

        candidates.append({
            "package": manifest["package"],
            "version": manifest["version"],
            "architecture": manifest["architecture"],
            "publisher": manifest["publisher"],
            "artifactSha256": record["artifactSha256"],
            "publisherKeySha256": record.get("publisherKeySha256"),
        })

    return sorted(
        candidates,
        key=lambda item: (
            item["package"],
            item["version"],
            item["architecture"],
        ),
    )


def review_reclamation(inventory, package, version, architecture):
    """Review one exact orphaned native library."""

    identity = (package, version, architecture)

    matches = [
        candidate
        for candidate in discover_orphans(inventory)
        if (
            candidate["package"],
            candidate["version"],
            candidate["architecture"],
        ) == identity
    ]

    if len(matches) != 1:
        raise RemovalError(
            "Library is not eligible for reclamation."
        )

    return {
        "operation": "reclaim",
        **matches[0],
        "preserveUserData": True,
    }


def authorize_reclamation(
    inventory, package, version, architecture, provider
):
    """Authorize an exact inventory review without deleting anything.

    The caller must establish administrative authority and hold
    the appropriate transaction locks before invoking this function.
    """

    identity = (package, version, architecture)
    review = review_reclamation(inventory, *identity)

    if not authorize(review, "reclaim", provider):
        raise RemovalError("Dependency reclamation denied.")

    if review_reclamation(inventory, *identity) != review:
        raise RemovalError(
            "Reclamation target changed after authorization."
        )

    return review
