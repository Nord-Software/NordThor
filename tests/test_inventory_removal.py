import tempfile
import unittest

from pathlib import Path

from nord_thor.inventory import (
    InventoryError,
    PackageInventory,
)


def manifest(package, dependencies=None):
    return {
        "formatVersion": 1,
        "package": package,
        "version": "1.0.0",
        "publisher": "nord-software",
        "type": "application",
        "architecture": "x86_64",
        "environment": "nordos",
        "dependencies": dependencies or {},
        "applications": [package],
    }


class InventoryRemovalTests(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.inventory = PackageInventory(
            Path(self.directory.name) / "inventory.sqlite3"
        )

        self.inventory.initialize()

        self.inventory.record_committed(
            manifest("nord-write"),
            "a" * 64,
            publisher_key_sha256="b" * 64,
        )

    def remove(self, digest="a" * 64):
        return self.inventory.record_removed(
            "nord-write",
            "1.0.0",
            "x86_64",
            expected_artifact_sha256=digest,
        )

    def test_remove_installed_package(self):
        self.assertTrue(self.remove())
        self.assertEqual(self.inventory.installed(), [])

    def test_reinstall_after_removal(self):
        self.remove()

        self.assertTrue(
            self.inventory.record_committed(
                manifest("nord-write"),
                "a" * 64,
                publisher_key_sha256="b" * 64,
            )
        )

    def test_reject_wrong_artifact(self):
        with self.assertRaises(InventoryError):
            self.remove("c" * 64)

        self.assertEqual(
            len(self.inventory.installed()), 1
        )

    def test_reject_required_package(self):
        self.inventory.record_committed(
            manifest(
                "nord-dependent",
                {"nord-write": "1.0.0"},
            ),
            "d" * 64,
        )

        with self.assertRaises(InventoryError):
            self.remove()

        self.assertEqual(
            len(self.inventory.installed()), 2
        )

    def test_reject_missing_package(self):
        self.remove()

        with self.assertRaises(InventoryError):
            self.remove()


if __name__ == "__main__":
    unittest.main()
