"""Maintenance-mode administrative dependency reclamation."""

import argparse
import json
import os
import sqlite3
import subprocess
import sys

from .installation import (
    installation_lock,
    require_no_pending_transactions,
)
from .reclamation import discover_orphans
from .reclamation_transaction import (
    inventory_for,
    reclaim_library,
    recover_reclamation_locked,
)
from .removal import RemovalError
from .system_removal import (
    require_maintenance,
    system_locations,
    transaction_lock,
    console_authorization_provider,
)
from .trust import load_system_policy


def list_system_orphans():
    store, _, _ = system_locations()

    with transaction_lock():
        with installation_lock(store):
            require_no_pending_transactions(store)
            candidates = discover_orphans(inventory_for(store))

    return {
        "state": "reviewed",
        "scope": "system-store",
        "candidates": candidates,
    }


def reclaim_system_library(package, version):
    require_maintenance()
    store, _, _ = system_locations()

    if not sys.stdin.isatty():
        raise RemovalError(
            "Interactive administrative console required."
        )

    def provider(challenge):
        require_maintenance()
        response = console_authorization_provider(challenge)
        require_maintenance()
        return response

    with transaction_lock():
        require_maintenance()

        result = reclaim_library(
            store,
            package,
            version,
            "x86_64",
            load_system_policy(),
            provider=provider,
        )

    return {**result, "scope": "system-store"}


def recover_system_reclamation():
    require_maintenance()
    store, _, _ = system_locations()

    with transaction_lock():
        with installation_lock(store):
            require_maintenance()

            if os.path.lexists(store / "removal-pending"):
                raise RemovalError(
                    "Conflicting pending removal transaction."
                )

            result = recover_reclamation_locked(
                store, inventory_for(store)
            )

    return {**result, "scope": "system-store"}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nord-thor-admin")
    commands = parser.add_subparsers(
        dest="operation", required=True
    )

    commands.add_parser("list-orphans")

    reclaim = commands.add_parser("reclaim")
    reclaim.add_argument("package")
    reclaim.add_argument("version")

    commands.add_parser("recover-reclamation")

    args = parser.parse_args(argv)

    os.umask(0o077)

    try:
        if args.operation == "list-orphans":
            result = list_system_orphans()

        elif args.operation == "reclaim":
            result = reclaim_system_library(
                args.package, args.version
            )

        else:
            result = recover_system_reclamation()

        print(json.dumps(result, indent=2))

        return 0 if result["state"] in (
            "reviewed", "reclaimed", "rolled-back", "none"
        ) else 1

    except (
        OSError, ValueError, sqlite3.Error,
        subprocess.SubprocessError, EOFError,
    ) as error:
        print(f"Thor reclamation: {error}", file=sys.stderr)
        return 1
