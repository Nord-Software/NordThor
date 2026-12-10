import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from contextlib import closing
from pathlib import Path

from nord_thor.inventory import (
    InventoryError,
    PackageInventory,
)


class InventoryTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.path = (
            Path(temporary.name) / "inventory.sqlite3"
        )

        self.inventory = PackageInventory(self.path)
        self.inventory.initialize()

        self.manifest = {
            "formatVersion": 1,
            "package": "nord-editor",
            "version": "1.0.0",
            "publisher": "nord-software",
            "type": "application",
            "architecture": "x86_64",
            "environment": "nordos",
            "dependencies": {
                "nord-toolkit": "1.0.0"
            },
            "applications": ["nord.editor"],
        }

        self.digest = "a" * 64

    def record(self):
        return self.inventory.record_committed(
            self.manifest,
            self.digest,
        )

    def test_empty_inventory(self):
        self.assertEqual(self.inventory.installed(), [])

    def test_persistent_inventory(self):
        self.record()

        reopened = PackageInventory(self.path)

        self.assertEqual(reopened.installed(), [{
            "manifest": self.manifest,
            "artifactSha256": self.digest,
        }])

    def test_multiple_versions(self):
        self.record()

        self.manifest["version"] = "2.0.0"
        self.record()

        self.assertEqual(
            len(self.inventory.installed()),
            2
        )

    def test_idempotent_record(self):
        self.assertTrue(self.record())
        self.assertFalse(self.record())

        self.assertEqual(
            len(self.inventory.installed()),
            1
        )

    def test_conflicting_artifact(self):
        self.record()

        with self.assertRaises(InventoryError):
            self.inventory.record_committed(
                self.manifest,
                "b" * 64,
            )

        self.assertEqual(
            self.inventory.installed()[0]["artifactSha256"],
            self.digest,
        )

    def test_invalid_checksum(self):
        with self.assertRaises(InventoryError):
            self.inventory.record_committed(
                self.manifest,
                "invalid",
            )

        self.assertEqual(self.inventory.installed(), [])

    def test_missing_inventory(self):
        missing = self.path.parent / "missing.sqlite3"

        with self.assertRaises(sqlite3.Error):
            PackageInventory(missing).installed()

        self.assertFalse(missing.exists())

    def test_schema_version(self):
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("PRAGMA user_version = 999")

        with self.assertRaises(InventoryError):
            self.inventory.installed()

    def test_no_inventory_overwrite(self):
        self.record()

        with self.assertRaises(FileExistsError):
            self.inventory.initialize()

        self.assertEqual(
            len(self.inventory.installed()),
            1
        )

    def test_package_filter(self):
        self.record()

        self.assertEqual(
            len(self.inventory.installed("nord-editor")),
            1
        )

        self.assertEqual(
            self.inventory.installed("nord-other"),
            []
        )

    def test_cli(self):
        self.record()

        for arguments in (
            ["list"],
            ["info", "nord-editor"],
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-m", "nord_thor.cli",
                        *arguments,
                        "--inventory", str(self.path),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )

                self.assertEqual(
                    json.loads(result.stdout),
                    self.inventory.installed(),
                )


    def test_persistent_publisher_provenance(self):
        self.inventory.record_committed(
            self.manifest,
            self.digest,
            publisher_key_sha256="b" * 64,
        )

        record = PackageInventory(
            self.path
        ).installed()[0]

        self.assertEqual(
            record["publisherKeySha256"],
            "b" * 64,
        )

    def test_invalid_publisher_provenance(self):
        with self.assertRaises(InventoryError):
            self.inventory.record_committed(
                self.manifest,
                self.digest,
                publisher_key_sha256="invalid",
            )

        self.assertEqual(self.inventory.installed(), [])

    def test_conflicting_publisher_provenance(self):
        self.inventory.record_committed(
            self.manifest,
            self.digest,
            publisher_key_sha256="b" * 64,
        )

        with self.assertRaises(InventoryError):
            self.inventory.record_committed(
                self.manifest,
                self.digest,
                publisher_key_sha256="c" * 64,
            )

    def test_legacy_inventory_migration(self):
        path = self.path.parent / "legacy.sqlite3"

        with closing(sqlite3.connect(path)) as database, database:
            database.execute("""
                CREATE TABLE packages (
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    architecture TEXT NOT NULL,
                    manifest TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    PRIMARY KEY (
                        package, version, architecture
                    )
                )
            """)

            database.execute("""
                INSERT INTO packages VALUES (?, ?, ?, ?, ?)
            """, (
                self.manifest["package"],
                self.manifest["version"],
                self.manifest["architecture"],
                json.dumps(self.manifest),
                self.digest,
            ))

            database.execute("PRAGMA user_version = 1")

        inventory = PackageInventory(path)

        self.assertTrue(inventory.migrate())
        self.assertFalse(inventory.migrate())

        self.assertEqual(inventory.installed(), [{
            "manifest": self.manifest,
            "artifactSha256": self.digest,
        }])


if __name__ == "__main__":
    unittest.main()
