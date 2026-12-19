"""Bridge committed Thor packages to Nord application publication."""

import copy
import os
import shutil
import tempfile

from pathlib import Path

from .authentication import (
    MAX_ARCHIVE_SIZE,
    copy_bounded,
)

from .installation import (
    installation_lock,
    verify_object,
)

from .inventory import PackageInventory
from .preparation import extract_verified_payload
from .resolver import package_identity
from .staging import validate_staging_root


class PublicationBridgeError(ValueError):
    pass


def publish_committed_application(
    store,
    package,
    version,
    architecture,
    trust_policy,
    *,
    approve,
    dependency_commit=None,
):
    """Publish a committed application into an isolated NordOS tree.

    Production publication authority is deliberately not enabled.
    """

    from nord_user_api.api import UserAPI
    from nord_user_api.publication import prepare_snapshot
    from nord_user_api.publisher import (
        protected_directory,
        publish_snapshot,
        verify_published,
    )

    if os.geteuid() == 0:
        raise PublicationBridgeError(
            "Development publication cannot run as root."
        )

    store = Path(store).absolute()

    validate_staging_root(store)

    inventory = PackageInventory(
        store / "inventory.sqlite3"
    )

    sandbox = store / "publication-sandbox"

    with installation_lock(store):

        matches = [
            record
            for record in inventory.installed(package)
            if package_identity(record["manifest"]) == (
                package,
                version,
                architecture,
            )
        ]

        if len(matches) != 1:
            raise PublicationBridgeError(
                "Package is not committed."
            )

        record = matches[0]
        manifest = record["manifest"]

        if (
            manifest["type"] != "application"
            or len(manifest["applications"]) != 1
            or bool(manifest["dependencies"]) != (dependency_commit is not None)
            or architecture != "x86_64"
        ):
            raise PublicationBridgeError(
                "Expected one native x86_64 application and a matching "
                "commit for any dependencies."
            )

        trust_policy.require_installed(record)

        objects = store / "objects"

        validate_staging_root(objects)

        artifact = objects / record["artifactSha256"]

        with tempfile.TemporaryDirectory(
            prefix=".publishing-",
            dir=store,
        ) as temporary:

            scratch = Path(temporary)

            verify_object(
                artifact,
                record,
                trust_policy,
                architecture,
                scratch,
            )

            archive = scratch / "package.npkg"

            measured = copy_bounded(
                artifact / "package.npkg",
                archive,
                MAX_ARCHIVE_SIZE,
            )

            if measured != record["artifactSha256"]:
                raise PublicationBridgeError(
                    "Committed artifact changed."
                )

            # Reconstruct publication input from the
            # authenticated package, not mutable loose files.
            payload = scratch / "payload"

            extract_verified_payload(
                archive,
                payload,
            )

            bundles = list(payload.iterdir())

            if (
                len(bundles) != 1
                or not bundles[0].is_dir()
                or bundles[0].suffix != ".app"
            ):
                raise PublicationBridgeError(
                    "Expected exactly one native app bundle."
                )

            binding = None
            if dependency_commit is not None:
                from .native_dependencies import materialize_runtime
                binding = materialize_runtime(
                    store, record, trust_policy, dependency_commit, bundles[0],
                )

            sandbox.mkdir(mode=0o700, exist_ok=True)
            validate_staging_root(sandbox)

            space = sandbox / "ApplicationSpace"
            quarantine = sandbox / "Quarantine"
            home = sandbox / "UserSpace"

            applications = (
                space / "NordOS/Applications"
            )

            for directory in (
                space,
                space / "NordOS",
                applications,
            ):
                directory.mkdir(
                    mode=0o755,
                    exist_ok=True,
                )

                protected_directory(
                    directory,
                    os.geteuid(),
                )

            for directory in (quarantine, home):
                directory.mkdir(
                    mode=0o700,
                    exist_ok=True,
                )

                validate_staging_root(directory)

            snapshot, receipt = prepare_snapshot(
                payload,
                bundles[0].name,
                quarantine,
                os.geteuid(),
                reflink=binding is not None,
            )

            try:
                identity = receipt["identity"]["id"]

                if identity != manifest["applications"][0]:
                    raise PublicationBridgeError(
                        "Bundle identity does not match "
                        "the signed package manifest."
                    )

                digest = receipt["sha256"]

                review = {
                    "package": package,
                    "version": version,
                    "application": identity,
                    "artifactSha256": (
                        record["artifactSha256"]
                    ),
                    "publicationSha256": digest,
                }

                if binding is not None:
                    review["dependencyEnvironment"] = binding

                if approve(copy.deepcopy(review)) is not True:
                    raise PublicationBridgeError(
                        "Application publication denied."
                    )

                # Existing publication infrastructure
                # remains responsible for activation.
                api = UserAPI(
                    home=home,
                    application_space=space,
                )

                destination = publish_snapshot(
                    quarantine,
                    applications,
                    snapshot.name,
                    digest,
                    registered_ids=api.installed_applications(),
                    owner=os.geteuid(),
                    reflink=binding is not None,
                )

                verify_published(
                    destination,
                    owner=os.geteuid(),
                )

                return {
                    **review,
                    "state": "published",
                    "scope": "development-sandbox",
                    "applicationSpace": str(space),
                    "userSpace": str(home),
                    "publication": str(destination),
                    "userProvisioned": False,
                    "systemInstallationAuthorized": False,
                }

            finally:
                shutil.rmtree(snapshot)
