import unittest

from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from nord_thor.removal import RemovalError
from nord_thor.system_install import SystemInstallationError
from nord_thor.system_removal import (
    remove_system_application,
    recover_system_removal,
    system_locations,
)


MODULE = "nord_thor.system_removal"


class SystemRemovalTests(unittest.TestCase):

    def test_unprivileged_system_removal_rejected(self):
        with patch(
            "nord_thor.system_install.os.geteuid",
            return_value=1000,
        ):
            with self.assertRaises(SystemInstallationError):
                system_locations()

    def test_noninteractive_removal_rejected(self):
        with (
            patch(
                MODULE + ".system_locations",
                return_value=(Path("/store"),) * 3,
            ),
            patch(
                MODULE + ".sys.stdin.isatty",
                return_value=False,
            ),
        ):
            with self.assertRaises(RemovalError):
                remove_system_application(
                    "nord-write",
                    "1.0.0",
                    "x86_64",
                )

    def test_system_removal_delegates_to_engine(self):
        paths = tuple(
            Path("/" + name)
            for name in ("store", "apps", "quarantine")
        )

        def provider(challenge):
            return None

        with (
            patch(
                MODULE + ".system_locations",
                return_value=paths,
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
                MODULE + "._remove_application",
                return_value={"state": "removed"},
            ) as engine,
            patch(
                MODULE + ".notify_catalog",
                return_value={"revision": "test-revision"},
            ) as notify,
        ):
            result = remove_system_application(
                "nord-write",
                "1.0.0",
                "x86_64",
                approval_provider=provider,
            )

            engine.assert_called_once_with(
                *paths,
                "nord-write",
                "1.0.0",
                "x86_64",
                "policy",
                provider=provider,
            )

            notify.assert_called_once_with("retire")

            self.assertEqual(result["state"], "removed")
            self.assertEqual(result["scope"], "system-store")
            self.assertEqual(
                result["catalog_revision"],
                "test-revision",
            )

    def test_system_recovery_notifies_restoration(self):
        with (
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
            patch(
                MODULE + ".recover_locked",
                return_value={"state": "rolled-back"},
            ),
            patch(
                MODULE + ".notify_catalog",
                return_value={"revision": "restored"},
            ) as notify,
        ):
            result = recover_system_removal()

            notify.assert_called_once_with("restore")

            self.assertEqual(
                result["state"], "rolled-back"
            )


if __name__ == "__main__":
    unittest.main()
