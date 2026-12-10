"""Deterministic native package dependency resolution."""

from .package import (
    SHA256,
    validate_manifest,
)


MAX_DEPENDENCY_DEPTH = 128


class ResolutionError(ValueError):
    pass


def package_identity(manifest):
    return (
        manifest["package"],
        manifest["version"],
        manifest["architecture"],
    )


def validate_record(record, authenticated=False):
    if not isinstance(record, dict):
        raise ResolutionError("Invalid package record.")

    manifest = validate_manifest(
        record.get("manifest")
    )

    digest = record.get("artifactSha256")

    if (
        not isinstance(digest, str)
        or not SHA256.fullmatch(digest)
    ):
        raise ResolutionError("Invalid artifact identity.")

    if authenticated and (
        record.get("authenticated") is not True
        or record.get("integrityVerified") is not True
    ):
        raise ResolutionError(
            "Candidate package is not authenticated."
        )

    return package_identity(manifest)


def resolve_dependencies(
    root,
    candidates,
    installed,
    architecture,
    *,
    allow_committed_root=False,
):
    """Construct a read-only installation plan.

    Candidate records must originate from package verification.
    This function does not grant installation authority.
    """

    if architecture not in ("x86_64", "aarch64"):
        raise ResolutionError(
            "Unsupported target architecture."
        )

    available = {}
    committed = set()

    def add(record, existing=False):
        identity = validate_record(
            record,
            authenticated=not existing,
        )

        previous = available.get(identity)

        if previous is not None and (
            previous["artifactSha256"]
            != record["artifactSha256"]
            or previous["manifest"]
            != record["manifest"]
        ):
            raise ResolutionError(
                "Conflicting package artifacts: "
                + ":".join(identity)
            )

        available[identity] = record

        if existing:
            committed.add(identity)

        return identity

    for record in installed:
        add(record, existing=True)

    for record in candidates:
        add(record)

    root_identity = validate_record(root)

    if allow_committed_root and root_identity in committed:
        existing = available[root_identity]

        if (
            existing["manifest"] != root["manifest"]
            or existing["artifactSha256"]
            != root["artifactSha256"]
        ):
            raise ResolutionError(
                "Committed root identity mismatch."
            )
    else:
        root_identity = add(root)

    if root_identity[2] not in (
        architecture, "all"
    ):
        raise ResolutionError(
            "Incompatible root package."
        )

    resolved = set()
    visiting = set()
    stack = []
    ordered = []

    def select(package, version):
        options = [
            (package, version, candidate_architecture)
            for candidate_architecture in (
                architecture, "all"
            )
        ]

        # Reuse an exact installed dependency when possible.
        for identity in options:
            if identity in committed:
                return identity

        for identity in options:
            if identity in available:
                return identity

        raise ResolutionError(
            f"Missing dependency: {package} {version}"
        )

    def visit(identity):
        if identity in resolved:
            return

        if identity in visiting:
            cycle = " -> ".join(
                f"{item[0]}@{item[1]}"
                for item in [*stack, identity]
            )

            raise ResolutionError(
                f"Circular dependency: {cycle}"
            )

        if len(stack) >= MAX_DEPENDENCY_DEPTH:
            raise ResolutionError(
                "Dependency depth limit exceeded."
            )

        visiting.add(identity)
        stack.append(identity)

        record = available[identity]
        manifest = record["manifest"]

        dependencies = []

        for package, version in sorted(
            manifest["dependencies"].items()
        ):
            selected = select(package, version)

            visit(selected)

            dependencies.append({
                "package": selected[0],
                "version": selected[1],
                "architecture": selected[2],
                "artifactSha256": (
                    available[selected]["artifactSha256"]
                ),
            })

        stack.pop()
        visiting.remove(identity)
        resolved.add(identity)

        ordered.append({
            "package": identity[0],
            "version": identity[1],
            "architecture": identity[2],
            "publisher": manifest["publisher"],
            "type": manifest["type"],
            "artifactSha256": record["artifactSha256"],
            "applications": manifest["applications"],
            "dependencies": dependencies,
            "action": (
                "reuse"
                if identity in committed
                else "install"
            ),
        })

    visit(root_identity)

    return {
        "mode": "preview-only",
        "architecture": architecture,
        "root": {
            "package": root_identity[0],
            "version": root_identity[1],
            "architecture": root_identity[2],
        },
        "packages": ordered,
        "installCount": sum(
            item["action"] == "install"
            for item in ordered
        ),
        "reuseCount": sum(
            item["action"] == "reuse"
            for item in ordered
        ),
        "installationAuthorized": False,
    }
