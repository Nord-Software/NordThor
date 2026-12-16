"""Administrative native application removal."""

import os
import platform
import sys

from .installation import installation_lock
from .inventory import PackageInventory
from .removal import RemovalError
from .removal_transaction import (
    _remove_application,
    recover_locked,
)
from .system_install import (
    SYSTEM_STORE,
    console_authorization_provider,
    protected_input,
    require_administrator,
)
from .trust import load_system_policy

from nord_user_api.notifications import notify_catalog
from nord_user_api.package_cli import (
    APPLICATIONS,
    TRANSACTIONS,
    transaction_lock,
    verify_authority_paths,
)
from nord_user_api.publisher import protected_directory


def system_locations():
    """Resolve only system-owned installation paths."""

    require_administrator()

    if platform.machine() != "x86_64":
        raise RemovalError("Unsupported system architecture.")

    verify_authority_paths()

    for directory in SYSTEM_STORE.parents:
        protected_directory(directory, 0)

    for directory in (
        SYSTEM_STORE,
        SYSTEM_STORE / "objects",
    ):
        protected_directory(directory, 0, private=True)

    inventory = SYSTEM_STORE / "inventory.sqlite3"

    protected_input(inventory)

    if inventory.stat().st_mode & 0o077:
        raise RemovalError("Inventory must be private.")

    return SYSTEM_STORE, APPLICATIONS, TRANSACTIONS


def notify_result(result):
    """Notify the existing application catalog."""

    if result["state"] not in ("removed", "rolled-back"):
        return result

    operation = (
        "retire"
        if result["state"] == "removed"
        else "restore"
    )

    try:
        event = notify_catalog(operation)
        result["catalog_revision"] = event["revision"]

    except OSError as error:
        result["notification_warning"] = str(error)

    return result


def remove_system_application(
    package,
    version,
    architecture,
    *,
    approval_provider=None,
):
    """Remove an application through trusted system authority.

    The caller must coordinate application shutdown
    before entering this interface.
    """

    store, applications, quarantine = system_locations()

    if approval_provider is None:
        if not sys.stdin.isatty():
            raise RemovalError(
                "Interactive administrative console required."
            )

        approval_provider = console_authorization_provider

    if not callable(approval_provider):
        raise RemovalError(
            "Invalid administrative authorization provider."
        )

    with transaction_lock():

        policy = load_system_policy()

        result = _remove_application(
            store,
            applications,
            quarantine,
            package,
            version,
            architecture,
            policy,
            provider=approval_provider,
        )

        result["scope"] = "system-store"

        return notify_result(result)


def recover_system_removal():
    """Recover an interrupted system removal.

    Recovery follows the recorded transaction outcome;
    it does not authorize a new removal.
    """

    store, applications, _ = system_locations()

    inventory = PackageInventory(
        store / "inventory.sqlite3"
    )

    with transaction_lock():
        with installation_lock(store):

            result = recover_locked(
                store,
                applications,
                inventory,
            )

        result["scope"] = "system-store"

        return notify_result(result)


def require_maintenance():
    """Restrict initial removal to an administrative rescue boot."""

    import subprocess

    require_administrator()

    expected = {
        "rescue.target": "active",
        "multi-user.target": "inactive",
        "graphical.target": "inactive",
        "nord-development-desktop.service": "inactive",
    }

    for unit, state in expected.items():
        result = subprocess.run(
            [
                "/usr/bin/systemctl",
                "show",
                "--property=ActiveState",
                "--value",
                unit,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        if (
            result.returncode != 0
            or result.stdout.strip() != state
        ):
            raise RemovalError(
                "Removal requires an administrative rescue boot "
                "with the desktop stopped."
            )


def main(argv=None):
    import argparse
    import json
    import sqlite3
    import subprocess

    parser = argparse.ArgumentParser(prog="nord-thor-admin")
    commands = parser.add_subparsers(
        dest="operation", required=True
    )

    remove = commands.add_parser("remove")
    remove.add_argument("package")
    remove.add_argument("version")

    commands.add_parser("recover-removal")

    args = parser.parse_args(argv)

    os.umask(0o022)

    try:
        require_maintenance()

        if args.operation == "recover-removal":
            result = recover_system_removal()

        else:
            if not sys.stdin.isatty():
                raise RemovalError(
                    "Interactive administrative console required."
                )

            def provider(challenge):
                require_maintenance()
                response = console_authorization_provider(challenge)
                require_maintenance()
                return response

            result = remove_system_application(
                args.package,
                args.version,
                "x86_64",
                approval_provider=provider,
            )

        print(json.dumps(result, indent=2))

        return 0 if result["state"] in (
            "removed", "rolled-back", "none"
        ) else 1

    except (
        OSError, ValueError, sqlite3.Error,
        subprocess.SubprocessError, EOFError,
    ) as error:
        print(f"Thor removal: {error}", file=sys.stderr)
        return 1
