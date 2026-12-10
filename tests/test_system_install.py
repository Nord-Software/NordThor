"""Administrative installation authority tests."""

import unittest

from unittest.mock import patch

from nord_thor.system_install import (
    SystemInstallationError,
    approve_at_console,
    install_system_application,
    validate_package_filename,
)


class SystemInstallationTests(unittest.TestCase):

    def test_unprivileged_installation_rejected(self):
        with patch(
            "nord_thor.system_install.os.geteuid",
            return_value=1000,
        ):
            with self.assertRaises(SystemInstallationError):
                install_system_application(
                    "editor.npkg",
                    "nord-software",
                )

    def test_valid_filename(self):
        self.assertEqual(
            validate_package_filename(
                "nord-write-0.4.1+git123-x86_64.npkg"
            ),
            "nord-write-0.4.1+git123-x86_64.npkg",
        )

    def test_invalid_filenames(self):
        for filename in (
            "../editor.npkg",
            "/tmp/editor.npkg",
            "subdir/editor.npkg",
            "editor.deb",
        ):
            with self.subTest(filename=filename):
                with self.assertRaises(
                    SystemInstallationError
                ):
                    validate_package_filename(filename)

    def test_noninteractive_approval_rejected(self):
        with patch(
            "sys.stdin.isatty",
            return_value=False,
        ):
            with self.assertRaises(SystemInstallationError):
                approve_at_console({}, "install")

    def test_explicit_approval(self):
        with patch(
            "sys.stdin.isatty",
            return_value=True,
        ), patch(
            "builtins.input",
            return_value="install",
        ):
            self.assertTrue(
                approve_at_console({}, "install")
            )

    def test_incorrect_approval_denied(self):
        with patch(
            "sys.stdin.isatty",
            return_value=True,
        ), patch(
            "builtins.input",
            return_value="yes",
        ):
            self.assertFalse(
                approve_at_console({}, "install")
            )


if __name__ == "__main__":
    unittest.main()
