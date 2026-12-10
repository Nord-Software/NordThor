"""Validate protected publisher trust policies."""

import copy
import json
import os
import tempfile
import unittest

from pathlib import Path

from nord_thor.trust import (
    PublisherTrustPolicy,
    TrustError,
    load_policy,
)


class PublisherTrustTests(unittest.TestCase):

    def setUp(self):
        self.key = "a" * 64

        self.document = {
            "formatVersion": 1,
            "publishers": {
                "nord-software": {
                    "keys": [self.key],
                    "packages": ["nord-write"],
                    "applications": ["nord.write"],
                }
            },
        }

        self.record = {
            "manifest": {
                "formatVersion": 1,
                "package": "nord-write",
                "version": "1.0.0",
                "publisher": "nord-software",
                "type": "application",
                "architecture": "x86_64",
                "environment": "nordos",
                "dependencies": {},
                "applications": ["nord.write"],
            },
            "publisherKeySha256": self.key,
            "authenticated": True,
            "integrityVerified": True,
            "installationAuthorized": False,
        }

    def require(self):
        return PublisherTrustPolicy(
            self.document
        ).require(self.record)

    def test_trusted_publisher(self):
        result = self.require()

        self.assertTrue(
            result["publisherPolicyVerified"]
        )

        self.assertFalse(
            result["installationAuthorized"]
        )

    def test_unknown_publisher(self):
        self.record["manifest"]["publisher"] = "unknown"

        with self.assertRaises(TrustError):
            self.require()

    def test_unknown_key(self):
        self.record["publisherKeySha256"] = "b" * 64

        with self.assertRaises(TrustError):
            self.require()

    def test_package_identity_impersonation(self):
        self.record["manifest"]["package"] = "nord-toolkit"

        with self.assertRaises(TrustError):
            self.require()

    def test_application_identity_impersonation(self):
        self.record["manifest"]["applications"] = [
            "nord.browser"
        ]

        with self.assertRaises(TrustError):
            self.require()

    def test_unauthenticated_package(self):
        self.record["authenticated"] = False

        with self.assertRaises(TrustError):
            self.require()

    def test_conflicting_publisher_ownership(self):
        self.document["publishers"]["other"] = copy.deepcopy(
            self.document["publishers"]["nord-software"]
        )

        with self.assertRaises(TrustError):
            self.require()

    def test_multiple_trusted_keys(self):
        second = "b" * 64

        self.document["publishers"]["nord-software"][
            "keys"
        ].append(second)

        self.record["publisherKeySha256"] = second

        self.assertTrue(
            self.require()["publisherPolicyVerified"]
        )

    def protected_fixture(self):
        # Avoid shared writable /tmp ancestors.
        temporary = tempfile.TemporaryDirectory(
            dir=Path.home()
        )

        self.addCleanup(temporary.cleanup)

        path = Path(temporary.name) / "trust.json"

        path.write_text(json.dumps(self.document))
        path.chmod(0o600)

        return path

    def test_load_protected_policy(self):
        path = self.protected_fixture()

        policy = load_policy(path, owner=os.geteuid())

        self.assertTrue(
            policy.require(self.record)[
                "publisherPolicyVerified"
            ]
        )

    def test_writable_policy_rejected(self):
        path = self.protected_fixture()
        path.chmod(0o666)

        with self.assertRaises(TrustError):
            load_policy(path, owner=os.geteuid())

    def test_writable_parent_rejected(self):
        path = self.protected_fixture()
        path.parent.chmod(0o777)

        self.addCleanup(path.parent.chmod, 0o700)

        with self.assertRaises(TrustError):
            load_policy(path, owner=os.geteuid())

    def test_symbolic_link_rejected(self):
        path = self.protected_fixture()

        link = path.parent / "link.json"
        link.symlink_to(path)

        with self.assertRaises(OSError):
            load_policy(link, owner=os.geteuid())


if __name__ == "__main__":
    unittest.main()
