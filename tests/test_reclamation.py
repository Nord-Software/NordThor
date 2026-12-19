"""Regression tests for version-aware dependency reclamation."""

import tempfile
import unittest

from pathlib import Path

from nord_thor.inventory import PackageInventory
from nord_thor.approval import decision_response
from nord_thor.removal import RemovalError
from nord_thor.reclamation import (
    discover_orphans,
    review_reclamation,
    authorize_reclamation,
)


class ReclamationTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.inventory = PackageInventory(
            Path(directory.name) / "inventory.sqlite3"
        )
        self.inventory.initialize()

    def install(self, name, version, digest,
                *, library=False, dependencies=None):
        manifest = {
            "formatVersion": 1,
            "package": name,
            "version": version,
            "publisher": "forge-probe",
            "type": "library" if library else "application",
            "architecture": "x86_64",
            "environment": "nordos",
            "dependencies": dependencies or {},
            "applications": [] if library else [name],
        }

        self.inventory.record_committed(
            manifest,
            digest * 64,
            publisher_key_sha256="f" * 64,
        )

    def remove(self, name, version, digest):
        self.inventory.record_removed(
            name,
            version,
            "x86_64",
            expected_artifact_sha256=digest * 64,
        )

    def candidates(self):
        return [
            (item["package"], item["version"])
            for item in discover_orphans(self.inventory)
        ]

    def populate(self):
        self.install("probe-library", "1", "a", library=True)
        self.install("probe-library", "2", "b", library=True)

        self.install(
            "probe-editor", "1", "c",
            dependencies={"probe-library": "1"},
        )
        self.install(
            "probe-viewer", "1", "d",
            dependencies={"probe-library": "1"},
        )
        self.install(
            "probe-next", "1", "e",
            dependencies={"probe-library": "2"},
        )

    def test_empty_inventory(self):
        self.assertEqual(self.candidates(), [])

    def test_applications_are_not_candidates(self):
        self.install("probe-editor", "1", "a")
        self.assertEqual(self.candidates(), [])

    def test_required_versions_are_protected(self):
        self.populate()
        self.assertEqual(self.candidates(), [])

    def test_removing_one_dependent_preserves_library(self):
        self.populate()
        self.remove("probe-editor", "1", "c")
        self.assertEqual(self.candidates(), [])

    def test_removing_final_dependent_exposes_exact_version(self):
        self.populate()
        self.remove("probe-editor", "1", "c")
        self.remove("probe-viewer", "1", "d")

        self.assertEqual(
            self.candidates(),
            [("probe-library", "1")],
        )

    def test_library_dependencies_are_protected(self):
        self.install("probe-library", "1", "a", library=True)

        self.install(
            "probe-wrapper", "1", "b",
            library=True,
            dependencies={"probe-library": "1"},
        )

        self.assertEqual(
            self.candidates(),
            [("probe-wrapper", "1")],
        )

    def test_discovery_does_not_modify_inventory(self):
        self.populate()
        self.remove("probe-editor", "1", "c")
        self.remove("probe-viewer", "1", "d")

        before = self.inventory.installed()

        for _ in range(3):
            self.assertEqual(
                self.candidates(),
                [("probe-library", "1")],
            )

        self.assertEqual(self.inventory.installed(), before)

    def test_reinstall_protects_orphaned_library(self):
        self.populate()
        self.remove("probe-editor", "1", "c")
        self.remove("probe-viewer", "1", "d")

        self.assertEqual(
            self.candidates(),
            [("probe-library", "1")],
        )

        self.install(
            "probe-editor", "1", "c",
            dependencies={"probe-library": "1"},
        )

        self.assertEqual(self.candidates(), [])


    def prepare_orphan(self):
        self.populate()
        self.remove("probe-editor", "1", "c")
        self.remove("probe-viewer", "1", "d")

    def authorize(self, provider, version="1"):
        return authorize_reclamation(
            self.inventory,
            "probe-library",
            version,
            "x86_64",
            provider,
        )

    def test_review_exact_artifact(self):
        self.prepare_orphan()

        review = review_reclamation(
            self.inventory,
            "probe-library",
            "1",
            "x86_64",
        )

        self.assertEqual(review["operation"], "reclaim")
        self.assertEqual(review["artifactSha256"], "a" * 64)
        self.assertEqual(review["publisherKeySha256"], "f" * 64)
        self.assertTrue(review["preserveUserData"])

    def test_explicit_approval_is_read_only(self):
        self.prepare_orphan()
        before = self.inventory.installed()

        def provider(challenge):
            self.assertEqual(challenge["operation"], "reclaim")
            return decision_response(challenge, True)

        result = self.authorize(provider)

        self.assertEqual(result["version"], "1")
        self.assertEqual(self.inventory.installed(), before)

    def test_denied_reclamation(self):
        self.prepare_orphan()
        before = self.inventory.installed()

        with self.assertRaises(RemovalError):
            self.authorize(
                lambda challenge: decision_response(challenge, False)
            )

        self.assertEqual(self.inventory.installed(), before)

    def test_wrong_operation_rejected(self):
        self.prepare_orphan()

        def provider(challenge):
            response = decision_response(challenge, True)
            response["operation"] = "remove"
            return response

        with self.assertRaises(RemovalError):
            self.authorize(provider)

    def test_required_version_never_requests_approval(self):
        self.prepare_orphan()
        called = []

        def provider(challenge):
            called.append(challenge)
            return decision_response(challenge, True)

        with self.assertRaises(RemovalError):
            self.authorize(provider, version="2")

        self.assertEqual(called, [])

    def test_new_dependent_invalidates_approval(self):
        self.prepare_orphan()

        def provider(challenge):
            self.install(
                "probe-editor", "1", "c",
                dependencies={"probe-library": "1"},
            )
            return decision_response(challenge, True)

        with self.assertRaises(RemovalError):
            self.authorize(provider)

        self.assertEqual(self.candidates(), [])

    def test_artifact_replacement_invalidates_approval(self):
        self.prepare_orphan()

        def provider(challenge):
            self.remove("probe-library", "1", "a")
            self.install("probe-library", "1", "9", library=True)
            return decision_response(challenge, True)

        with self.assertRaises(RemovalError):
            self.authorize(provider)

        candidates = discover_orphans(self.inventory)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["artifactSha256"], "9" * 64)


if __name__ == "__main__":
    unittest.main()
