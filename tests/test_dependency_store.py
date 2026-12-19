"""Signed development-store integration tests. Use a private scratch directory."""

import errno
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nord_thor.builder import build_package, sign_package
from nord_thor.dependency_store import DependencyStoreError, provision_environment
from nord_thor.installation import InstallationError, commit_transaction
from nord_thor.inventory import PackageInventory
from nord_thor.resolver import ResolutionError
from nord_thor.staging import StagingError, canonical_json, stage_transaction
from nord_thor.trust import PublisherTrustPolicy, TrustError


ARCH = "x86_64"
REQUIRE_CLONE = os.getenv("NORD_REQUIRE_REFLINK") == "1"


def simulate_ioctl(dst, request, src):
    """Test double for filesystems without FICLONE. Never used by the live test."""
    if request != 0x40049409:
        raise AssertionError("Expected Linux FICLONE")
    with os.fdopen(os.dup(src), "rb") as reader, os.fdopen(os.dup(dst), "wb") as writer:
        shutil.copyfileobj(reader, writer)
    return 0


class DependencyStoreTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = self.root = Path(temporary.name)
        self.store, self.stage = root / "store", root / "stage"
        self.store.mkdir(mode=0o700)
        self.stage.mkdir(mode=0o700)
        self.inventory = PackageInventory(self.store / "inventory.sqlite3")
        self.inventory.initialize()

        self.private = root / "key.pem"
        self.public = root / "publisher.pem"
        for args in (["genpkey", "-algorithm", "ED25519", "-out", self.private],
                     ["pkey", "-in", self.private, "-pubout", "-out", self.public]):
            subprocess.run(["/usr/bin/openssl", *args], check=True, capture_output=True)
        der = subprocess.check_output([
            "/usr/bin/openssl", "pkey", "-pubin", "-in", self.public, "-outform", "DER",
        ])
        fingerprint = hashlib.sha256(der).hexdigest()
        self.policy = PublisherTrustPolicy({
            "formatVersion": 2, "publishers": {"studio": {"grants": [
                {"type": "application", "keys": [fingerprint],
                 "packages": ["editor", "viewer"], "applications": ["editor", "viewer"]},
                {"type": "library", "keys": [fingerprint],
                 "packages": ["lib-common", "lib-helper"], "applications": []},
            ]}},
        })
        if not REQUIRE_CLONE and self._testMethodName != "test_live_reflink":
            clone = patch("nord_thor.dependency_store.fcntl.ioctl", side_effect=simulate_ioctl)
            clone.start()
            self.addCleanup(clone.stop)

    def package(self, name, version="1", dependencies=None, arch=ARCH):
        application = name in {"editor", "viewer"}
        base = self.root / f"{name}-{version}-{arch}"
        payload = base / "payload"
        folder = payload / "data"
        folder.mkdir(parents=True)
        (folder / "sample").write_bytes((name + version + arch).encode() * 8192)
        archive = base / (name + ".npkg")
        build_package({
            "formatVersion": 1, "package": name, "version": version,
            "environment": "nordos", "architecture": arch, "publisher": "studio",
            "type": "application" if application else "library",
            "applications": [name] if application else [],
            "dependencies": dependencies or {},
        }, payload, archive)
        signed = sign_package(archive, self.private)
        return archive, Path(signed["signature"]), self.public, "studio"

    def install(self, package, *dependencies):
        staged = stage_transaction(
            package, dependencies, self.inventory, self.stage, ARCH, trust_policy=self.policy,
        )
        result = commit_transaction(
            self.stage, staged["transaction"], self.store, self.policy, ARCH,
            approve=lambda review: review["receiptSha256"] == staged["receiptSha256"],
        )
        self.assertEqual(result["state"], "committed")
        self.assertFalse(result["activated"])
        return result

    def editor(self):
        return self.install(self.package("editor", dependencies={"lib-common": "1"}),
                            self.package("lib-common"))

    def provision(self, commit, app="editor", *, policy=None, arch=ARCH):
        return provision_environment(
            self.stage, commit["transaction"], self.store, policy or self.policy, arch,
            application=app, approved_digest=commit["receiptSha256"],
        )

    def source(self):
        digest = self.inventory.installed("lib-common")[0]["artifactSha256"]
        return self.store / "objects" / digest / "payload" / "data/sample"

    def sample(self, tree):
        digest = self.inventory.installed("lib-common")[0]["artifactSha256"]
        return tree / "libraries" / digest / "data/sample"

    def exercise_sharing(self):
        first = self.editor()
        self.assertEqual(first["installedCount"], 2)
        tree = self.provision(first)
        a = self.sample(tree)
        original = self.source()
        # No input archive or staged transaction is available for app two.
        shutil.rmtree(self.root / f"lib-common-1-{ARCH}")
        shutil.rmtree(self.stage / first["transaction"])
        second = self.install(self.package("viewer", dependencies={"lib-common": "1"}))
        self.assertEqual((second["installedCount"], second["reuseCount"]), (1, 1))
        b = self.sample(self.provision(second, "viewer"))
        self.assertEqual(len(self.inventory.installed("lib-common")), 1)
        self.assertEqual(len(list((self.store / "objects").iterdir())), 3)
        self.assertEqual(len({p.stat().st_ino for p in (original, a, b)}), 3)
        baseline = original.read_bytes()
        self.assertEqual(a.read_bytes(), baseline)
        self.assertEqual(a.stat().st_mode & 0o777, 0o444)
        # Simulate a write by the owner of this disposable development store.
        a.chmod(0o600)
        with a.open("r+b") as stream:
            stream.write(b"changed")
        a.chmod(0o444)
        self.assertNotEqual(a.read_bytes(), baseline)
        self.assertEqual(original.read_bytes(), baseline)
        self.assertEqual(b.read_bytes(), baseline)
        self.assertEqual(b, self.sample(self.provision(second, "viewer")))

    def test_live_reflink(self):
        if not REQUIRE_CLONE:
            # Skip only when the host itself reports no clone support.
            import fcntl
            with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dst:
                src.write(b"x" * 65536)
                src.flush()
                try:
                    fcntl.ioctl(dst.fileno(), 0x40049409, src.fileno())
                except OSError as exc:
                    if exc.errno in {errno.EOPNOTSUPP, errno.ENOTTY, errno.EXDEV}:
                        self.skipTest("No FICLONE on this test filesystem")
                    raise
        self.exercise_sharing()

    def test_signed_reuse_and_independent_writes(self):
        self.exercise_sharing()

    def test_versioned_transitive_dependencies_and_idempotence(self):
        first = self.install(
            self.package("editor", dependencies={"lib-helper": "1"}),
            self.package("lib-helper", dependencies={"lib-common": "1"}),
            self.package("lib-common", arch="all"),
        )
        a = self.provision(first)
        # Side-by-side native build must not retarget the approved 'all' edge.
        self.install(self.package("lib-common"))
        b = self.provision(self.install(
            self.package("editor", "2", {"lib-common": "2"}), self.package("lib-common", "2"),
        ))
        self.assertNotEqual(a, b)
        with patch("nord_thor.dependency_store._reflink", side_effect=AssertionError):
            self.assertEqual(self.provision(first), a)
        pins = json.loads((a / "lock.json").read_bytes())["libraries"]
        self.assertEqual([(p["package"], p["version"], p["architecture"]) for p in pins],
                         [("lib-common", "1", "all"), ("lib-helper", "1", ARCH)])
        self.assertEqual(json.loads((b / "lock.json").read_bytes())["libraries"][0]["version"], "2")
        self.assertEqual({p.name for p in (a / "libraries").iterdir()},
                         {p["artifactSha256"] for p in pins})

    def test_missing_exact_version_fails_before_install(self):
        with self.assertRaises(ResolutionError):
            self.install(self.package("editor", dependencies={"lib-common": "2"}),
                         self.package("lib-common"))
        self.assertEqual(self.inventory.installed(), [])

    def test_wrong_receipt_application_architecture_or_trust(self):
        result = self.editor()
        for invalid in ("viewer", "../escape"):
            with self.assertRaises(DependencyStoreError):
                self.provision(result, invalid)
        with self.assertRaises(DependencyStoreError):
            self.provision(dict(result, receiptSha256="0" * 64))
        with self.assertRaises(DependencyStoreError):
            self.provision(result, arch="aarch64")
        with self.assertRaises(TrustError):
            self.provision(result, policy=PublisherTrustPolicy({"formatVersion": 2, "publishers": {}}))
        self.assertFalse((self.store / "environments").exists())

    def test_graph_must_match_signed_manifests(self):
        result = self.editor()
        path = self.stage / result["transaction"] / "receipt.json"
        receipt = json.loads(path.read_bytes())
        receipt.pop("receiptSha256")
        receipt["plan"]["packages"][-1]["dependencies"] = []
        forged = hashlib.sha256(canonical_json(receipt)).hexdigest()
        path.write_text(json.dumps(dict(receipt, receiptSha256=forged)))
        with self.assertRaisesRegex(DependencyStoreError, "graph"):
            self.provision(dict(result, receiptSha256=forged))

    def test_refuse_app_as_library(self):
        result = self.install(self.package("editor", dependencies={"viewer": "1"}),
                              self.package("viewer"))
        with self.assertRaisesRegex(DependencyStoreError, "libraries"):
            self.provision(result)

    def test_corrupt_retained_payload_blocks_reuse(self):
        result = self.editor()
        self.provision(result)
        original = self.source()
        original.chmod(0o600)
        original.write_bytes(b"tampered")
        original.chmod(0o444)
        with self.assertRaises(InstallationError):
            self.provision(result)

    def test_reject_corrupt_clone_and_symlink(self):
        result = self.editor()
        a = self.sample(self.provision(result))
        a.chmod(0o600)
        a.write_bytes(b"tampered")
        a.chmod(0o444)
        with self.assertRaises(DependencyStoreError):
            self.provision(result)
        a.unlink()
        a.symlink_to(self.source())
        with self.assertRaises(InstallationError):
            self.provision(result)

    def test_symlink_parent_does_not_redirect_output(self):
        result = self.editor()
        (self.store / "environments").symlink_to(self.stage)
        with self.assertRaises(StagingError):
            self.provision(result)
        self.assertFalse((self.stage / "nordos").exists())

    def test_clone_failure_never_publishes_partial_generation(self):
        result = self.editor()
        with patch("nord_thor.dependency_store.fcntl.ioctl",
                   side_effect=OSError(errno.EOPNOTSUPP, "no clone")):
            with self.assertRaises(OSError):
                self.provision(result)
        self.assertEqual(list(self.store.glob(".provision-*")), [])
        self.assertEqual(list((self.store / "environments/nordos" / ARCH / "editor").iterdir()), [])
        self.assertTrue(self.sample(self.provision(result)).is_file())
