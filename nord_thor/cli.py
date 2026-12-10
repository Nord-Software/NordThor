"""Thor command-line interface."""

import argparse
import json
import platform
import sqlite3

from pathlib import Path

from . import VERSION
from .package import inspect_package
from .inventory import PackageInventory
from .authentication import verify_package
from .resolver import resolve_dependencies
from .staging import stage_transaction
from .trust import load_system_policy
from .review import review_transaction
from .builder import build_package, load_manifest, sign_package


def main():
    parser = argparse.ArgumentParser(prog="thor")

    parser.add_argument(
        "--version",
        action="version",
        version=VERSION,
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    inspect = commands.add_parser("inspect")

    inspect.add_argument("package", type=Path)

    inspect.add_argument(
        "--architecture",
        default=platform.machine(),
    )

    verify = commands.add_parser("verify")

    verify.add_argument("package", type=Path)

    verify.add_argument(
        "--signature", type=Path, required=True
    )

    verify.add_argument(
        "--public-key", type=Path, required=True
    )

    verify.add_argument(
        "--publisher", required=True
    )

    verify.add_argument(
        "--architecture",
        default=platform.machine(),
    )

    verify.add_argument(
        "--system-trust",
        action="store_true",
    )

    for command in ("plan", "stage"):
        plan = commands.add_parser(command)

        plan.add_argument("package", type=Path)

        plan.add_argument(
            "--signature", type=Path, required=True
        )

        plan.add_argument(
            "--public-key", type=Path, required=True
        )

        plan.add_argument(
            "--publisher", required=True
        )

        plan.add_argument(
            "--inventory", type=Path, required=True
        )

        plan.add_argument(
            "--architecture",
            default=platform.machine(),
        )

        plan.add_argument(
            "--dependency",
            nargs=4,
            action="append",
            default=[],
            metavar=(
                "PACKAGE", "SIGNATURE", "PUBLIC_KEY", "PUBLISHER"
            ),
        )


        if command == "stage":
            plan.add_argument(
                "--system-trust",
                action="store_true",
            )
            plan.add_argument(
                "--staging-root",
                type=Path,
                required=True,
            )

    review = commands.add_parser("review")

    review.add_argument("transaction")

    review.add_argument(
        "--staging-root", type=Path, required=True
    )

    review.add_argument(
        "--inventory", type=Path, required=True
    )

    review.add_argument(
        "--architecture",
        default=platform.machine(),
    )

    build = commands.add_parser("build")

    build.add_argument("manifest", type=Path)
    build.add_argument("payload", type=Path)

    build.add_argument(
        "--output", type=Path, required=True
    )

    sign = commands.add_parser("sign")

    sign.add_argument("package", type=Path)

    sign.add_argument(
        "--private-key", type=Path, required=True
    )

    sign.add_argument(
        "--output", type=Path
    )

    listing = commands.add_parser("list")
    listing.add_argument(
        "--inventory", type=Path, required=True
    )

    information = commands.add_parser("info")
    information.add_argument("package")
    information.add_argument(
        "--inventory", type=Path, required=True
    )

    args = parser.parse_args()

    try:
        if args.command == "build":
            result = build_package(
                load_manifest(args.manifest),
                args.payload,
                args.output,
            )
        elif args.command == "sign":
            result = sign_package(
                args.package,
                args.private_key,
                args.output,
            )
        elif args.command == "inspect":
            result = inspect_package(
                args.package,
                args.architecture,
            )
        elif args.command == "verify":
            result = verify_package(
                args.package,
                args.signature,
                args.public_key,
                args.publisher,
                args.architecture,
            )
            if args.system_trust:
                result = load_system_policy().require(result)

        elif args.command == "plan":
            inventory = PackageInventory(args.inventory)

            root = verify_package(
                args.package,
                args.signature,
                args.public_key,
                args.publisher,
                args.architecture,
            )

            candidates = [
                verify_package(
                    package,
                    signature,
                    public_key,
                    publisher,
                    args.architecture,
                )
                for package, signature, public_key, publisher
                in args.dependency
            ]

            result = resolve_dependencies(
                root,
                candidates,
                inventory.installed(),
                args.architecture,
            )
        elif args.command == "stage":
            result = stage_transaction(
                (
                    args.package,
                    args.signature,
                    args.public_key,
                    args.publisher,
                ),
                args.dependency,
                PackageInventory(args.inventory),
                args.staging_root,
                args.architecture,
                trust_policy=(
                    load_system_policy()
                    if args.system_trust
                    else None
                ),
            )
        elif args.command == "review":
            result = review_transaction(
                args.staging_root,
                args.transaction,
                PackageInventory(args.inventory),
                load_system_policy(),
                args.architecture,
            )
        else:
            inventory = PackageInventory(args.inventory)

            result = inventory.installed(
                args.package
                if args.command == "info"
                else None
            )

        print(json.dumps(result, indent=2))

        return 0

    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Thor: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
