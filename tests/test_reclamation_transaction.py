"""Filesystem and interruption tests for library reclamation."""

import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from nord_thor.approval import decision_response
from nord_thor.installation import (
    InstallationError,
    installation_lock,
    require_no_pending_transactions,
)
from nord_thor.inventory import PackageInventory
from nord_thor.reclamation_transaction import (
    reclaim_library,
    recover_reclamation_locked,
)
from nord_thor.removal import RemovalError


MODULE = "nord_thor.reclamation_transaction"


class ReclamationTransactionTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.store = Path(temporary.name)
        self.objects = self.store / "objects"
        self.objects.mkdir(mode=0o700)

        self.inventory = PackageInventory(
            self.store / "inventory.sqlite3"
        )
        self.inventory.initialize()
        self.inventory.path.chmod(0o600)

        self.pending = self.store / "reclamation-pending"

        self.v1 = self.install_library("1", "a")
        self.v2 = self.install_library("2", "b")

        self.inventory.record_committed(
            {
                "formatVersion": 1,
                "package": "probe-next",
                "version": "1",
                "publisher": "forge-probe",
                "type": "application",
                "architecture": "x86_64",
                "environment": "nordos",
                "dependencies": {"probe-library": "2"},
                "applications": ["probe-next"],
            },
            "c" * 64,
            publisher_key_sha256="f" * 64,
        )

        verifier = patch(MODULE + ".verify_object")
        self.verify = verifier.start()
        self.addCleanup(verifier.stop)

    def install_library(self, version, digest):
        artifact = digest * 64

        self.inventory.record_committed(
            {
                "formatVersion": 1,
                "package": "probe-library",
                "version": version,
                "publisher": "forge-probe",
                "type": "library",
                "architecture": "x86_64",
                "environment": "nordos",
                "dependencies": {},
                "applications": [],
            },
            artifact,
            publisher_key_sha256="f" * 64,
        )

        directory = self.objects / artifact
        directory.mkdir(mode=0o700)
        (directory / "fixture").write_text(version)

        return directory

    def reclaim(self, version="1", provider=None):
        return reclaim_library(
            self.store,
            "probe-library",
            version,
            "x86_64",
            None,
            provider=provider or (
                lambda challenge:
                    decision_response(challenge, True)
            ),
        )

    def recover(self):
        with installation_lock(self.store):
            return recover_reclamation_locked(
                self.store, self.inventory
            )

    def versions(self):
        return {
            record["manifest"]["version"]
            for record in self.inventory.installed()
            if record["manifest"]["package"] == "probe-library"
        }

    def assert_v2_preserved(self):
        self.assertEqual(
            (self.v2 / "fixture").read_text(), "2"
        )
        self.assertIn("2", self.versions())

    def test_successful_reclamation(self):
        result = self.reclaim()

        self.assertEqual(result["state"], "reclaimed")
        self.assertFalse(self.v1.exists())
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.versions(), {"2"})
        self.assertTrue(
            (Path(result["history"]) / "journal.json").is_file()
        )
        self.assert_v2_preserved()

    def test_denial_preserves_object(self):
        with self.assertRaises(RemovalError):
            self.reclaim(
                provider=lambda challenge:
                    decision_response(challenge, False)
            )

        self.assertTrue(self.v1.exists())
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.versions(), {"1", "2"})

    def test_required_library_is_protected(self):
        with self.assertRaises(RemovalError):
            self.reclaim(version="2")

        self.verify.assert_not_called()
        self.assert_v2_preserved()

    def test_verification_failure_preserves_object(self):
        self.verify.side_effect = InstallationError(
            "Simulated integrity failure"
        )

        with self.assertRaises(InstallationError):
            self.reclaim()

        self.assertTrue(self.v1.exists())
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.versions(), {"1", "2"})

    def test_inventory_failure_rolls_back(self):
        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=RuntimeError("Simulated failure"),
        ):
            with self.assertRaises(RuntimeError):
                self.reclaim()

        self.assertTrue(self.v1.exists())
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.versions(), {"1", "2"})
        self.assert_v2_preserved()

    def test_interruption_before_commit(self):
        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.reclaim()

        self.assertFalse(self.v1.exists())
        self.assertTrue((self.pending / "object").exists())
        self.assertEqual(self.versions(), {"1", "2"})

        with self.assertRaises(InstallationError):
            require_no_pending_transactions(self.store)

        result = self.recover()

        self.assertEqual(result["state"], "rolled-back")
        self.assertTrue(self.v1.exists())
        self.assertFalse(self.pending.exists())
        self.assert_v2_preserved()

    def test_interruption_after_commit(self):
        original = PackageInventory.record_removed

        def interrupted(inventory, *args, **kwargs):
            original(inventory, *args, **kwargs)
            raise KeyboardInterrupt

        with patch.object(
            PackageInventory,
            "record_removed",
            interrupted,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.reclaim()

        self.assertTrue((self.pending / "object").exists())
        self.assertEqual(self.versions(), {"2"})

        result = self.recover()

        self.assertEqual(result["state"], "reclaimed")
        self.assertFalse(self.v1.exists())
        self.assertFalse(self.pending.exists())
        self.assert_v2_preserved()

    def test_pending_removal_blocks_reclamation(self):
        (self.store / "removal-pending").mkdir(mode=0o700)

        with self.assertRaises(InstallationError):
            self.reclaim()

        self.assertTrue(self.v1.exists())
        self.assertEqual(self.versions(), {"1", "2"})

    def test_pending_symlink_blocks_mutation(self):
        self.pending.symlink_to(self.store / "missing")

        with self.assertRaises(InstallationError):
            require_no_pending_transactions(self.store)

    def test_recovery_without_pending_transaction(self):
        self.assertEqual(self.recover(), {"state": "none"})
        self.assertEqual(self.versions(), {"1", "2"})


    def test_interruption_during_object_deletion(self):
        (self.v1 / "second-file").write_text("remaining data")

        import shutil

        original_rmtree = shutil.rmtree

        def interrupted(directory, *args, **kwargs):
            if Path(directory) != self.pending / "object":
                return original_rmtree(directory, *args, **kwargs)

            (Path(directory) / "fixture").unlink()
            raise KeyboardInterrupt

        with patch(
            MODULE + ".shutil.rmtree",
            side_effect=interrupted,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.reclaim()

        self.assertEqual(self.versions(), {"2"})
        self.assertFalse(self.v1.exists())
        self.assertTrue(self.pending.exists())

        retired = self.pending / "object"

        self.assertFalse((retired / "fixture").exists())
        self.assertTrue((retired / "second-file").exists())

        result = self.recover()

        self.assertEqual(result["state"], "reclaimed")
        self.assertFalse(self.pending.exists())
        self.assertFalse(self.v1.exists())
        self.assert_v2_preserved()

        self.assertEqual(self.recover(), {"state": "none"})

    def test_pending_reclamation_blocks_second_reclamation(self):
        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.reclaim()

        with self.assertRaises(InstallationError):
            self.reclaim()

        self.assertEqual(
            self.recover()["state"],
            "rolled-back",
        )

        self.assertEqual(
            self.reclaim()["state"],
            "reclaimed",
        )

        self.assert_v2_preserved()

    def test_recovery_rejects_ambiguous_object_state(self):
        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.reclaim()

        self.v1.mkdir(mode=0o700)

        with self.assertRaises(RemovalError):
            self.recover()

        self.assertTrue(self.pending.exists())
        self.assertTrue(self.v1.exists())
        self.assertTrue((self.pending / "object").exists())
        self.assertEqual(self.versions(), {"1", "2"})
        self.assert_v2_preserved()


if __name__ == "__main__":
    unittest.main()
