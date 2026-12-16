import tempfile
import unittest

from pathlib import Path

from nord_thor.approval import decision_response
from nord_thor.inventory import PackageInventory
from nord_thor.removal import (
    RemovalError,
    authorize_removal,
    review_removal,
)


class RemovalTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.inventory = PackageInventory(
            Path(directory.name) / "inventory.sqlite3"
        )
        self.inventory.initialize()

        self.identity = (
            "nord-write", "1.0.0", "x86_64"
        )

        self.record("nord-write")

    def record(
        self,
        package,
        dependencies=None,
        application=None,
        artifact="a",
    ):
        self.inventory.record_committed(
            {
                "formatVersion": 1,
                "package": package,
                "version": "1.0.0",
                "publisher": "nord-software",
                "type": "application",
                "architecture": "x86_64",
                "environment": "nordos",
                "dependencies": dependencies or {},
                "applications": [application or package],
            },
            artifact * 64,
            publisher_key_sha256="b" * 64,
        )

    def review(self):
        return review_removal(
            self.inventory, *self.identity
        )

    def authorize(self, provider):
        return authorize_removal(
            self.inventory, *self.identity, provider
        )

    def test_review_exact_package(self):
        result = self.review()

        self.assertEqual(result["application"], "nord-write")
        self.assertEqual(result["artifactSha256"], "a" * 64)
        self.assertTrue(result["preserveUserData"])

        self.assertEqual(
            len(self.inventory.installed()), 1
        )

    def test_authorized_review(self):
        result = self.authorize(
            lambda challenge: decision_response(
                challenge, True
            )
        )

        self.assertEqual(result, self.review())

    def test_denied_review(self):
        with self.assertRaises(RemovalError):
            self.authorize(
                lambda challenge: decision_response(
                    challenge, False
                )
            )

        self.assertEqual(
            len(self.inventory.installed()), 1
        )

    def test_boolean_not_authorization(self):
        with self.assertRaises(RemovalError):
            self.authorize(lambda challenge: True)

    def test_wrong_operation_rejected(self):
        def provider(challenge):
            response = decision_response(challenge, True)
            response["operation"] = "install"
            return response

        with self.assertRaises(RemovalError):
            self.authorize(provider)

    def test_modified_artifact_rejected(self):
        def provider(challenge):
            self.inventory.record_removed(
                *self.identity,
                expected_artifact_sha256="a" * 64,
            )
            self.record("nord-write", artifact="c")

            return decision_response(challenge, True)

        with self.assertRaises(RemovalError):
            self.authorize(provider)

    def test_dependency_blocks_removal(self):
        self.record(
            "nord-dependent",
            dependencies={"nord-write": "1.0.0"},
        )

        with self.assertRaises(RemovalError):
            self.review()

    def test_ambiguous_ownership_rejected(self):
        self.record(
            "nord-other",
            application="nord-write",
        )

        with self.assertRaises(RemovalError):
            self.review()

    def test_missing_package_rejected(self):
        self.inventory.record_removed(
            *self.identity,
            expected_artifact_sha256="a" * 64,
        )

        with self.assertRaises(RemovalError):
            self.review()


if __name__ == "__main__":
    unittest.main()
