"""Administrative native application installation for NordOS."""

import argparse
import json
import os
import platform
import plistlib
import re
import shutil
import socket
import sqlite3
import stat
import sys
import tempfile

from contextlib import ExitStack
from pathlib import Path

from .approval import authorize, decision_response
from .graphical_consent import consent_provider
from .authentication import MAX_ARCHIVE_SIZE, copy_bounded
from .installation import (
    _commit_transaction,
    installation_lock,
    require_no_pending_transactions,
    verify_object,
)
from .inventory import PackageInventory
from .package import valid_identifier
from .preparation import extract_verified_payload
from .resolver import package_identity
from .protected_dependencies import (
    attach_committed, native_validator, publication_details, stage_application,
)
from .trust import load_system_policy


SYSTEM_STORE = Path(
    "/ApplicationSpace/NordOS/System/Installation/Thor"
)

INBOX = SYSTEM_STORE / "Inbox"
STAGING = SYSTEM_STORE / "Staging"

PACKAGE_FILENAME = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.npkg"
)


class SystemInstallationError(ValueError):
    pass


def require_administrator():
    if os.geteuid() != 0:
        raise SystemInstallationError(
            "Administrative installation requires root."
        )


def validate_package_filename(filename):
    if (
        not isinstance(filename, str)
        or not PACKAGE_FILENAME.fullmatch(filename)
    ):
        raise SystemInstallationError(
            "Invalid package filename."
        )

    return filename


def protected_input(path):
    information = path.lstat()

    if (
        not stat.S_ISREG(information.st_mode)
        or information.st_uid != 0
        or information.st_mode & 0o7022
        or information.st_nlink != 1
    ):
        raise SystemInstallationError(
            "Unprotected installation input."
        )

    return path


def approve_at_console(review, operation):
    """Obtain an explicit decision from the administrator."""

    if not sys.stdin.isatty():
        raise SystemInstallationError(
            "Installation approval requires an interactive console."
        )

    print(
        json.dumps(review, indent=2),
        file=sys.stderr,
        flush=True,
    )

    print(
        f"Type {operation} to approve this transaction: ",
        end="",
        file=sys.stderr,
        flush=True,
    )

    response = input()

    return response == operation


def console_authorization_provider(challenge):
    approved = approve_at_console(
        challenge["review"],
        challenge["operation"],
    )

    return decision_response(challenge, approved)


def prepare_committed_bundle(
    record,
    objects,
    quarantine,
    policy,
    architecture,
    *, approved_plan=None,
):
    """Prepare publication from a verified committed artifact."""

    from nord_user_api.publication import prepare_snapshot

    manifest = record["manifest"]

    if (
        manifest["type"] != "application"
        or len(manifest["applications"]) != 1
        or architecture != "x86_64"
        or manifest["architecture"] != architecture
    ):
        raise SystemInstallationError(
            "Unsupported native application package."
        )

    artifact = objects / record["artifactSha256"]

    with tempfile.TemporaryDirectory(
        prefix=".thor-publication-",
        dir=quarantine,
    ) as temporary:

        scratch = Path(temporary)

        verify_object(
            artifact,
            record,
            policy,
            architecture,
            scratch,
        )

        archive = scratch / "package.npkg"

        digest = copy_bounded(
            artifact / "package.npkg",
            archive,
            MAX_ARCHIVE_SIZE,
        )

        if digest != record["artifactSha256"]:
            raise SystemInstallationError(
                "Committed artifact changed."
            )

        payload = scratch / "payload"

        extract_verified_payload(archive, payload)

        bundles = list(payload.iterdir())

        if (
            len(bundles) != 1
            or not bundles[0].is_dir()
            or bundles[0].suffix != ".app"
        ):
            raise SystemInstallationError(
                "Expected one native application bundle."
            )

        if manifest["dependencies"]:
            attach_committed(record, objects, scratch, bundles[0], policy, approved_plan)

        snapshot, receipt = prepare_snapshot(
            payload,
            bundles[0].name,
            quarantine,
            os.geteuid(),
            reflink=bool(manifest["dependencies"]),
        )

        try:
            identity = receipt["identity"]["id"]

            if identity != manifest["applications"][0]:
                raise SystemInstallationError(
                    "Application identity does not match package."
                )

            metadata = plistlib.loads(
                (
                    snapshot
                    / "payload.app/Contents/Info.plist"
                ).read_bytes()
            )

            if (
                metadata.get("CFBundleShortVersionString")
                != manifest["version"]
            ):
                raise SystemInstallationError(
                    "Application version does not match package."
                )

            return snapshot, receipt

        except Exception:
            shutil.rmtree(snapshot)
            raise


def install_system_application(
    filename, publisher, *, approval_provider=None
):
    """Install from the protected administrative inbox."""

    require_administrator()

    filename = validate_package_filename(filename)

    if not valid_identifier(publisher):
        raise SystemInstallationError(
            "Invalid publisher identity."
        )

    if platform.machine() != "x86_64":
        raise SystemInstallationError(
            "Unsupported system architecture."
        )

    if approval_provider is None:
        if not sys.stdin.isatty():
            raise SystemInstallationError(
                "Interactive administrative console required."
            )

        approval_provider = console_authorization_provider

    if not callable(approval_provider):
        raise SystemInstallationError(
            "Invalid administrative authorization provider."
        )

    from nord_user_api.api import UserAPI
    from nord_user_api.package_cli import (
        SPACE,
        TRANSACTIONS,
        publish,
        reserved_identities,
        transaction_lock,
        verify_authority_paths,
    )
    from nord_user_api.lifecycle import retired_identities
    from nord_user_api.package_cli import RETIRED
    from nord_user_api.notifications import notify_catalog
    from nord_user_api.publisher import protected_directory

    verify_authority_paths()

    for directory in SYSTEM_STORE.parents:
        protected_directory(directory, 0)

    for directory in (SYSTEM_STORE, INBOX, STAGING):
        protected_directory(directory, 0, private=True)

    package_input = (
        protected_input(INBOX / filename),
        protected_input(INBOX / (filename + ".sig")),
        protected_input(INBOX / "publisher.pem"),
        publisher,
    )

    policy = load_system_policy()

    inventory = PackageInventory(
        SYSTEM_STORE / "inventory.sqlite3"
    )

    with transaction_lock():

        with installation_lock(SYSTEM_STORE):

            require_no_pending_transactions(SYSTEM_STORE)

            if not inventory.path.exists():
                inventory.initialize()

            protected_input(inventory.path)

            if inventory.path.stat().st_mode & 0o077:
                raise SystemInstallationError(
                    "Inventory must be private."
                )

        with stage_application(
            package_input, inventory, STAGING, policy, protected_input,
        ) as (staging, staged):
            root = staged["plan"]["root"]
            selected = staged["plan"]["packages"][-1]
            dependent = bool(selected["dependencies"])
            identifier = selected["applications"][0]

            api = UserAPI(application_space=SPACE)

            if identifier in (
                reserved_identities(api)
                | retired_identities(RETIRED)
            ):
                raise SystemInstallationError(
                    "Application identity already registered."
                )

            committed = _commit_transaction(
                staging,
                staged["transaction"],
                SYSTEM_STORE,
                policy,
                "x86_64",
                validate_payload=native_validator() if dependent else None,
                approve=lambda review: (
                    review["receiptSha256"] == staged["receiptSha256"]
                    and review["plan"] == staged["plan"]
                    and authorize(review, "install", approval_provider)
                ),
            )

        result = {
            "transaction": staged["transaction"],
            "package": root["package"],
            "version": root["version"],
            "application": identifier,
            "state": "committed",
            "scope": "system-store",
            "packageCommitted": True,
            "systemInstallationAuthorized": True,
            "publicationConfirmed": False,
            "userProvisioned": False,
        }

        snapshot = None

        try:
            identity = (
                root["package"],
                root["version"],
                root["architecture"],
            )

            matches = [
                record
                for record in inventory.installed(
                    root["package"]
                )
                if package_identity(
                    record["manifest"]
                ) == identity
            ]

            if len(matches) != 1:
                raise SystemInstallationError(
                    "Committed package record missing."
                )

            if (committed["receiptSha256"] != staged["receiptSha256"]
                    or matches[0]["artifactSha256"] != selected["artifactSha256"]):
                raise SystemInstallationError("Commit differs from the reviewed application.")
            with installation_lock(SYSTEM_STORE):
                snapshot, receipt = prepare_committed_bundle(
                    matches[0],
                    SYSTEM_STORE / "objects",
                    TRANSACTIONS,
                    policy,
                    "x86_64",
                    approved_plan=staged["plan"],
                )

            publication_review = {
                "publisher": matches[0]["manifest"]["publisher"],
                "application": identifier,
                "version": root["version"],
                "artifactSha256": (
                    matches[0]["artifactSha256"]
                ),
                "publicationSha256": receipt["sha256"],
            }

            if dependent:
                publication_review["dependencyEnvironment"] = publication_details(
                    snapshot, committed["receiptSha256"],
                )

            if not authorize(
                publication_review,
                "publish",
                approval_provider,
            ):
                raise SystemInstallationError(
                    "Application publication denied."
                )

            # Use the existing NordOS administrative
            # publication and catalog verification logic.
            publication = publish(
                snapshot.name,
                receipt["sha256"],
                reflink=dependent,
            )

            result.update({
                "state": "published",
                "publicationConfirmed": True,
                "publication": publication,
            })

        except Exception as error:
            return {
                **result,
                "failedPhase": "publication",
                "error": str(error),
            }

        finally:
            if snapshot is not None:
                shutil.rmtree(snapshot)

        try:
            event = notify_catalog("publish")

            result["catalog_revision"] = event["revision"]

        except OSError as error:
            result["notification_warning"] = str(error)

        return result


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in (
        "list-orphans", "reclaim", "recover-reclamation"
    ):
        from .system_reclamation import main as reclamation_main
        return reclamation_main(argv)

    if argv and argv[0] in ("remove", "recover-removal"):
        from .system_removal import main as removal_main
        return removal_main(argv)

    parser = argparse.ArgumentParser(
        prog="nord-thor-admin"
    )

    parser.add_argument("package")
    parser.add_argument("--publisher", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--protected-session",
        type=int,
        nargs=2,
        metavar=("UID", "FD"),
        help="Use the isolated session's private authorization channel",
    )
    mode.add_argument(
        "--graphical-consent",
        action="store_true",
        help="Require native graphical consent before console approval",
    )

    arguments = parser.parse_args(argv)

    os.umask(0o022)

    try:
        provider = None

        if arguments.graphical_consent:
            require_administrator()

            if not sys.stdin.isatty():
                raise SystemInstallationError(
                    "Administrative console required."
                )

            provider = consent_provider(
                console_authorization_provider
            )

        with ExitStack() as stack:
            if arguments.protected_session:
                from .protected_authorization import protected_provider

                require_administrator()
                uid, descriptor = arguments.protected_session
                if descriptor < 3:
                    raise SystemInstallationError("Invalid authorization descriptor.")
                channel = stack.enter_context(socket.socket(fileno=descriptor))
                provider = protected_provider(channel, uid)

            result = install_system_application(
                arguments.package,
                arguments.publisher,
                approval_provider=provider,
            )

        print(json.dumps(result, indent=2))

        return (
            0 if result["state"] == "published"
            else 1
        )

    except (
        OSError,
        ValueError,
        sqlite3.Error,
        EOFError,
    ) as error:
        print(
            f"Thor administrative installation: {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())
