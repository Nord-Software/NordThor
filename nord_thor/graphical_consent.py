"""Native graphical consent for administrative transactions.

Graphical consent is not administrative authentication.
The trusted administrative provider must independently approve
the same transaction.
"""

import os
import pwd
import subprocess
from pathlib import Path

from .approval import decision_response


PROMPT = "/usr/bin/nord-installation-permission-preview"

# Development VM session. Production session selection will
# be provided by the NordOS session authority.
SESSION_USER = "nordtest"

SESSION_PROGRAM = (
    b"/usr/bin/python3",
    b"/usr/libexec/nord-shell-session.py",
)


def session_environment():
    account = pwd.getpwnam(SESSION_USER)

    if account.pw_uid == 0:
        raise ValueError("Invalid graphical session identity.")

    required = (
        "HOME",
        "XDG_RUNTIME_DIR",
        "WAYLAND_DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
    )

    optional = (
        "XDG_CONFIG_HOME",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
    )

    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue

        try:
            if process.stat().st_uid != account.pw_uid:
                continue

            arguments = (
                process / "cmdline"
            ).read_bytes().split(b"\0")

            if tuple(arguments[:2]) != SESSION_PROGRAM:
                continue

            environment = dict(
                os.fsdecode(item).split("=", 1)
                for item in (
                    process / "environ"
                ).read_bytes().split(b"\0")
                if b"=" in item
            )

            if not all(environment.get(key) for key in required):
                continue

            if environment["HOME"] != account.pw_dir:
                continue

            if environment["XDG_RUNTIME_DIR"] != \
                    f"/run/user/{account.pw_uid}":
                continue

            return {
                key: environment[key]
                for key in required + optional
                if key in environment
            }

        except (OSError, UnicodeError, ValueError):
            continue

    raise ValueError("Active NordOS graphical session unavailable.")


def transaction_metadata(challenge):
    operation = challenge["operation"]
    review = challenge["review"]

    # The legacy preview program can display only one package.
    # Never present a multi-package transaction as a standalone application.
    if "dependencyEnvironment" in review:
        raise ValueError("Use the protected session or administrative console.")

    if operation == "install":
        packages = review["plan"]["packages"]

        if len(packages) != 1:
            raise ValueError("Expected one application package.")

        package = packages[0]

        if len(package["applications"]) != 1:
            raise ValueError("Expected one application identity.")

        application = package["applications"][0]
        publisher = package["publisher"]
        version = package["version"]
        artifact = package["artifactSha256"]

        details = f"Artifact SHA-256: {artifact}"

    elif operation == "publish":
        application = review["application"]
        publisher = review["publisher"]
        version = review["version"]
        artifact = review["artifactSha256"]

        details = (
            f"Artifact SHA-256: {artifact}\n"
            f"Publication SHA-256: {review['publicationSha256']}"
        )

    else:
        raise ValueError("Unsupported authorization operation.")

    return application, publisher, version, details


def presentation(challenge):
    application, publisher, version, details = transaction_metadata(challenge)
    operation = challenge["operation"]

    return [
        application,
        f"applications.{operation}",
        f"Publisher: {publisher}\nVersion: {version}",
        details,
    ]


def show_prompt(challenge):
    if os.geteuid() != 0:
        return False

    environment = session_environment()

    command = [
        "/usr/bin/systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--expand-environment=no",
        f"--uid={SESSION_USER}",
        "--property=NoNewPrivileges=yes",
        "--property=RuntimeMaxSec=120",
        "--property=KillMode=control-group",
    ]

    for key, value in environment.items():
        command.append(f"--setenv={key}={value}")

    command.extend([PROMPT, *presentation(challenge)])

    result = subprocess.run(
        command,
        stdin=subprocess.DEVNULL,
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C",
        },
        timeout=135,
        check=False,
    )

    return result.returncode == 0


def consent_provider(administrator, *, presenter=show_prompt):
    """Require both graphical consent and administrative approval."""

    def provider(challenge):
        if presenter(challenge) is not True:
            return decision_response(challenge, False)

        return administrator(challenge)

    return provider
