import unittest

from types import SimpleNamespace
from unittest.mock import patch

from nord_thor.removal import RemovalError
from nord_thor.system_removal import require_maintenance


class RemovalConsoleTests(unittest.TestCase):

    def check(self, desktop="inactive"):
        states = {
            "rescue.target": "active",
            "multi-user.target": "inactive",
            "graphical.target": "inactive",
            "nord-development-desktop.service": desktop,
        }

        def run(command, **kwargs):
            return SimpleNamespace(
                returncode=0,
                stdout=states[command[-1]] + "\n",
            )

        with (
            patch("nord_thor.system_removal.require_administrator"),
            patch("subprocess.run", side_effect=run),
        ):
            require_maintenance()

    def test_maintenance_allowed(self):
        self.check()

    def test_running_desktop_rejected(self):
        with self.assertRaises(RemovalError):
            self.check("active")

    def test_failed_status_query_rejected(self):
        with (
            patch("nord_thor.system_removal.require_administrator"),
            patch(
                "subprocess.run",
                return_value=SimpleNamespace(
                    returncode=1,
                    stdout="",
                ),
            ),
        ):
            with self.assertRaises(RemovalError):
                require_maintenance()


if __name__ == "__main__":
    unittest.main()
