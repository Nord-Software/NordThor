"""Regression tests for exact publisher grants and legacy policy migration."""
import json
import unittest
from unittest.mock import patch

from nord_thor import trust


def signed(key, package, *apps, publisher="studio"):
    return dict(
        manifest=dict(formatVersion=1, package=package, publisher=publisher,
                      version="1.0", type="application", architecture="x86_64",
                      environment="nordos", dependencies={}, applications=list(apps)),
        publisherKeySha256=key, artifactSha256="f" * 64, authenticated=True,
        integrityVerified=True, installationAuthorized=False,
    )


def encode(document):
    return json.dumps(document).encode()


class ScopedTrustTests(unittest.TestCase):
    def setUp(self):
        self.old = signed("a" * 64, "writer", "editor")
        self.new = signed("b" * 64, "catalog", "store")
        self.legacy = dict(formatVersion=1, publishers={
            "studio": dict(keys=["a" * 64, "c" * 64], packages=["writer", "reader"],
                           applications=["editor", "viewer"]),
            "other": dict(keys=["e" * 64], packages=["other"], applications=["other"]),
        })
        self.inputs = dict(publisher="studio", key="b" * 64, package="catalog", application="store")
        self.source = encode(self.legacy)
        self.next = trust.plan_application_grant(self.source, **self.inputs)
        self.policy = trust.parse_policy(self.next)

    def test_migration_preserves_every_legacy_scope_and_rotation_key(self):
        candidate = json.loads(self.next)
        self.assertEqual(candidate["formatVersion"], 2)
        self.assertEqual(encode(self.legacy), self.source)
        self.assertEqual(self.next, trust.plan_application_grant(self.source, **self.inputs))
        for publisher, entry in self.legacy["publishers"].items():
            self.assertEqual(candidate["publishers"][publisher]["grants"][0], entry)
        with self.assertRaises(trust.TrustError):
            trust.parse_policy(self.source).require(self.new)
        for record in (self.old, self.new, signed("c" * 64, "reader", "editor", "viewer"),
                       signed("e" * 64, "other", "other", publisher="other")):
            self.assertFalse(self.policy.require(record)["installationAuthorized"])
            self.assertFalse(self.policy.require_installed(record)["installationAuthorized"])

    def test_live_and_inventory_checks_block_cross_signing(self):
        for record in (dict(self.old, publisherKeySha256="b" * 64),
                       dict(self.new, publisherKeySha256="a" * 64),
                       signed("a" * 64, "writer", "store"),
                       signed("b" * 64, "catalog", "editor"),
                       signed("b" * 64, "catalog", "store", "editor"),
                       signed("e" * 64, "catalog", "store", publisher="other")):
            for check in (self.policy.require, self.policy.require_installed):
                with self.subTest(record=record, check=check), self.assertRaises(trust.TrustError):
                    check(record)

    def test_application_key_cannot_sign_a_system_package_or_skip_authentication(self):
        for kind in ("system", "library", "subsystem"):
            manifest = dict(self.new["manifest"], applications=[], type=kind)
            with self.assertRaises(trust.TrustError):
                self.policy.require(dict(self.new, manifest=manifest))
        for field in ("authenticated", "integrityVerified"):
            with self.assertRaises(trust.TrustError):
                self.policy.require(dict(self.new, **{field: False}))

    def test_disjoint_new_identity_for_existing_key_does_not_merge_grants(self):
        new = trust.plan_application_grant(self.next, publisher="studio", key="a" * 64,
                                           package="calculator", application="calc")
        policy = trust.parse_policy(new)
        policy.require(signed("a" * 64, "calculator", "calc"))
        for record in (signed("a" * 64, "calculator", "editor"),
                       signed("a" * 64, "writer", "calc"), signed("c" * 64, "calculator", "calc")):
            with self.assertRaises(trust.TrustError):
                policy.require(record)

    def test_conflicts_do_not_change_any_grant(self):
        for replacement in ({}, {"publisher": "different"}, {"package": "reader"},
                            {"application": "other"}, {"key": "c" * 64}):
            with self.assertRaises(trust.TrustError):
                trust.plan_application_grant(self.next, **(self.inputs | replacement))
        for replacement in ({"package": "reader"}, {"application": "editor"},
                            {"publisher": "../invalid"}, {"key": None}, {"application": ""}):
            with self.assertRaises(trust.TrustError):
                trust.plan_application_grant(self.source, **(self.inputs | replacement))

    def test_reject_mixed_schemas_duplicate_names_and_invalid_grants(self):
        entry = self.legacy["publishers"]["studio"]
        for version, value in ((True, entry), (3, entry), (1, {"grants": [entry]}),
                               (1, dict(entry, type="application")), (2, entry),
                               (2, {"grants": None}), (2, {"grants": []}),
                               (2, {"grants": [entry], "keys": []}), (2, {"grants": [entry, entry]})):
            with self.assertRaises(trust.TrustError):
                trust.parse_policy(encode(dict(formatVersion=version, publishers={"studio": value})))
        for change in ({"keys": []}, {"keys": ["a"*64]*2}, {"keys": [None]}, {"packages": [1]},
                       {"applications": ["x", "x"]}, {"type": []}, {"type": "library"},
                       {"extra": True}, {"applications": []}, {"packages": []}):
            doc = json.loads(self.next)
            doc["publishers"]["studio"]["grants"][1].update(change)
            with self.assertRaises(trust.TrustError):
                trust.parse_policy(encode(doc))
        with self.assertRaises(ValueError):
            trust.plan_application_grant(b'{"formatVersion":1,"publishers":{},"publishers":{}}',
                                         **self.inputs)

    def test_output_size_limit_and_table_isolation(self):
        with patch.object(trust, "MAX_POLICY_SIZE", len(self.source)):
            with self.assertRaises(trust.TrustError):
                trust.plan_application_grant(self.source, **self.inputs)
        doc = json.loads(self.next)
        policy = trust.PublisherTrustPolicy(doc)
        doc["publishers"]["studio"]["grants"][0]["keys"].append("b" * 64)
        with self.assertRaises(trust.TrustError):
            policy.require(dict(self.old, publisherKeySha256="b" * 64))
