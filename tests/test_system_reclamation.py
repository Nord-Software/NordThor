"""Administrative authority tests for dependency reclamation."""

import unittest

from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from nord_thor.approval import create_challenge, validate_decision
from nord_thor.removal import RemovalError
from nord_thor.system_install import (
    SystemInstallationError,
    console_authorization_provider,
    main as admin_main,
)
from nord_thor.system_reclamation import (
    list_system_orphans,
    reclaim_system_library,
    recover_system_reclamation,
)


MODULE = "nord_thor.system_reclamation"


class SystemReclamationTests(unittest.TestCase):

    def test_unprivileged_discovery_rejected(self):
        with patch(
            "nord_thor.system_install.os.geteuid",
            return_value=1000,
        ):
            with self.assertRaises(SystemInstallationError):
                list_system_orphans()

    def test_maintenance_required_for_reclamation(self):
        with patch(
            MODULE + ".require_maintenance",
            side_effect=RemovalError("Maintenance required"),
        ):
            with self.assertRaises(RemovalError):
                reclaim_system_library("probe-library", "1")

    def test_maintenance_required_for_recovery(self):
        with patch(
            MODULE + ".require_maintenance",
            side_effect=RemovalError("Maintenance required"),
        ):
            with self.assertRaises(RemovalError):
                recover_system_reclamation()

    def test_noninteractive_reclamation_rejected(self):
        with (
            patch(MODULE + ".require_maintenance"),
            patch(
                MODULE + ".system_locations",
                return_value=(Path("/store"),) * 3,
            ),
            patch(
                MODULE + ".sys.stdin.isatty",
                return_value=False,
            ),
            patch(MODULE + ".reclaim_library") as engine,
        ):
            with self.assertRaises(RemovalError):
                reclaim_system_library("probe-library", "1")

            engine.assert_not_called()

    def test_reclamation_delegates_to_engine(self):
        with (
            patch(MODULE + ".require_maintenance") as maintenance,
            patch(
                MODULE + ".system_locations",
                return_value=(Path("/store"),) * 3,
            ),
            patch(
                MODULE + ".sys.stdin.isatty",
                return_value=True,
            ),
            patch(
                MODULE + ".transaction_lock",
                side_effect=nullcontext,
            ),
            patch(
                MODULE + ".load_system_policy",
                return_value="policy",
            ),
            patch(
                MODULE + ".reclaim_library",
                return_value={"state": "reclaimed"},
            ) as engine,
        ):
            result = reclaim_system_library(
                "probe-library", "1"
            )

            self.assertEqual(
                engine.call_args.args,
                (
                    Path("/store"),
                    "probe-library",
                    "1",
                    "x86_64",
                    "policy",
                ),
            )

            self.assertTrue(
                callable(engine.call_args.kwargs["provider"])
            )
            self.assertGreaterEqual(maintenance.call_count, 2)
            self.assertEqual(result["scope"], "system-store")
            self.assertEqual(result["state"], "reclaimed")

    def test_console_approval_requires_exact_operation(self):
        challenge = create_challenge(
            {"package": "probe-library", "version": "1"},
            "reclaim",
        )

        for response, expected in (
            ("reclaim", True),
            ("remove", False),
            ("yes", False),
            ("", False),
        ):
            with self.subTest(response=response):
                with (
                    patch(
                        "nord_thor.system_install.sys.stdin.isatty",
                        return_value=True,
                    ),
                    patch("builtins.input", return_value=response),
                    patch("nord_thor.system_install.sys.stderr", StringIO()),
                ):
                    decision = console_authorization_provider(
                        challenge
                    )

                self.assertEqual(
                    validate_decision(challenge, decision),
                    expected,
                )

    def test_conflicting_removal_blocks_recovery(self):
        with (
            patch(MODULE + ".require_maintenance"),
            patch(
                MODULE + ".system_locations",
                return_value=(Path("/store"),) * 3,
            ),
            patch(
                MODULE + ".transaction_lock",
                side_effect=nullcontext,
            ),
            patch(
                MODULE + ".installation_lock",
                return_value=nullcontext(),
            ),
            patch(MODULE + ".os.path.lexists", return_value=True),
            patch(MODULE + ".recover_reclamation_locked") as engine,
        ):
            with self.assertRaises(RemovalError):
                recover_system_reclamation()

            engine.assert_not_called()

    def test_administrative_command_routing(self):
        for arguments in (
            ["list-orphans"],
            ["reclaim", "probe-library", "1"],
            ["recover-reclamation"],
        ):
            with self.subTest(arguments=arguments):
                with patch(
                    MODULE + ".main",
                    return_value=0,
                ) as handler:
                    self.assertEqual(admin_main(arguments), 0)
                    handler.assert_called_once_with(arguments)


if __name__ == "__main__":
    unittest.main()
