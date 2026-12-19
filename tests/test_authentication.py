"""Validate Thor publisher authentication."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest

from pathlib import Path

from nord_thor.authentication import verify_package
from nord_thor.package import PackageError


class AuthenticationTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.package = self.root / "editor.npkg"
        self.signature = self.root / "editor.npkg.sig"
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"

        self.generate_key(self.private, self.public)

        self.manifest = {
            "formatVersion": 1,
            "package": "nord-editor",
            "version": "1.0.0",
            "publisher": "nord-software",
            "type": "application",
            "architecture": "x86_64",
            "environment": "nordos",
            "dependencies": {},
            "applications": ["nord.editor"],
        }

        self.build()
        self.sign()

    def openssl(self, *arguments):
        subprocess.run(
            ["/usr/bin/openssl", *arguments],
            capture_output=True,
            check=True,
        )

    def generate_key(self, private, public):
        self.openssl(
            "genpkey",
            "-algorithm", "ED25519",
            "-out", str(private),
        )

        self.openssl(
            "pkey",
            "-in", str(private),
            "-pubout",
            "-out", str(public),
        )

    def build(self, mode=0o644):
        name = "payload/Editor.app/example"
        content = b"Thor authentication test"

        checksums = {
            name: hashlib.sha256(content).hexdigest()
        }

        with tarfile.open(
            self.package,
            "w",
            format=tarfile.USTAR_FORMAT,
        ) as archive:

            for path, data in (
                (
                    "manifest.json",
                    json.dumps(self.manifest).encode()
                ),
                (
                    "checksums.json",
                    json.dumps(checksums).encode()
                ),
                (name, content),
            ):
                entry = tarfile.TarInfo(path)
                entry.size = len(data)
                entry.mode = mode if path == name else 0o644

                archive.addfile(
                    entry,
                    io.BytesIO(data),
                )

    def sign(self):
        message = self.root / "message.bin"

        message.write_bytes(
            b"NordThor-NPKG-Signature-v1\x00"
            + hashlib.sha256(
                self.package.read_bytes()
            ).digest()
        )

        self.openssl(
            "pkeyutl",
            "-sign",
            "-inkey", str(self.private),
            "-rawin",
            "-in", str(message),
            "-out", str(self.signature),
        )

    def verify(
        self,
        publisher="nord-software",
        public_key=None,
        architecture="x86_64",
    ):
        return verify_package(
            self.package,
            self.signature,
            public_key or self.public,
            publisher,
            architecture,
        )

    def test_authenticated_package(self):
        result = self.verify()

        self.assertTrue(result["authenticated"])
        self.assertTrue(result["integrityVerified"])

        self.assertFalse(
            result["installationAuthorized"]
        )

        self.assertEqual(
            result["artifactSha256"],
            hashlib.sha256(
                self.package.read_bytes()
            ).hexdigest(),
        )

        self.assertEqual(
            result["signatureAlgorithm"],
            "Ed25519",
        )

    def test_wrong_publisher(self):
        with self.assertRaises(PackageError):
            self.verify(publisher="another-publisher")

    def test_wrong_key(self):
        other_private = self.root / "other-private.pem"
        other_public = self.root / "other-public.pem"

        self.generate_key(
            other_private,
            other_public,
        )

        with self.assertRaises(PackageError):
            self.verify(public_key=other_public)

    def test_modified_package(self):
        # Rebuild a structurally valid package but retain
        # the original publisher signature.
        self.manifest["version"] = "2.0.0"
        self.build()

        with self.assertRaises(PackageError):
            self.verify()

    def test_missing_signature(self):
        self.signature.unlink()

        with self.assertRaises(FileNotFoundError):
            self.verify()

    def test_modified_signature(self):
        signature = bytearray(
            self.signature.read_bytes()
        )

        signature[0] ^= 1

        self.signature.write_bytes(signature)

        with self.assertRaises(PackageError):
            self.verify()

    def test_invalid_signature_size(self):
        self.signature.write_bytes(b"invalid")

        with self.assertRaises(PackageError):
            self.verify()

    def test_authenticated_invalid_package(self):
        # A valid signature cannot override package policy.
        self.manifest["package"] = "../invalid"

        self.build()
        self.sign()

        with self.assertRaises(PackageError):
            self.verify()

    def test_incompatible_architecture(self):
        with self.assertRaises(PackageError):
            self.verify(architecture="aarch64")

    def test_cli(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m", "nord_thor.cli",
                "verify", str(self.package),
                "--signature", str(self.signature),
                "--public-key", str(self.public),
                "--publisher", "nord-software",
                "--architecture", "x86_64",
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        response = json.loads(result.stdout)

        self.assertTrue(response["authenticated"])

        self.assertFalse(
            response["installationAuthorized"]
        )


    def stage(self, trust_policy=None):
        from nord_thor.inventory import PackageInventory
        from nord_thor.staging import stage_transaction

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        if not inventory.path.exists():
            inventory.initialize()

        staging = self.root / "staging"
        staging.mkdir(mode=0o700, exist_ok=True)

        return stage_transaction(
            (
                self.package,
                self.signature,
                self.public,
                "nord-software",
            ),
            [],
            inventory,
            staging,
            "x86_64",
            trust_policy=trust_policy,
        )

    def test_stage_authenticated_package(self):
        from nord_thor.inventory import PackageInventory

        result = self.stage()
        directory = Path(result["directory"])

        self.assertEqual(result["state"], "staged")
        self.assertFalse(result["installationAuthorized"])
        self.assertEqual(result["plan"]["installCount"], 1)
        self.assertEqual(len(result["artifacts"]), 1)

        artifact = result["artifacts"][0]
        staged = directory / artifact["path"]

        self.assertEqual(
            staged.read_bytes(),
            self.package.read_bytes(),
        )

        verified = verify_package(
            staged,
            directory / artifact["signature"],
            directory / artifact["publicKey"],
            artifact["publisher"],
            "x86_64",
        )

        self.assertTrue(verified["authenticated"])

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        self.assertEqual(inventory.installed(), [])

    def test_stage_receipt_integrity(self):
        from nord_thor.staging import canonical_json

        result = self.stage()

        receipt = json.loads(
            (
                Path(result["directory"])
                / "receipt.json"
            ).read_text()
        )

        digest = receipt.pop("receiptSha256")

        self.assertEqual(
            digest,
            hashlib.sha256(
                canonical_json(receipt)
            ).hexdigest(),
        )

    def test_stage_multiple_transactions(self):
        first = self.stage()
        second = self.stage()

        self.assertNotEqual(
            first["transaction"],
            second["transaction"],
        )

        self.assertTrue(
            Path(first["directory"]).is_dir()
        )

        self.assertTrue(
            Path(second["directory"]).is_dir()
        )

    def test_stage_rejects_modified_package(self):
        self.manifest["version"] = "2.0.0"
        self.build()

        with self.assertRaises(PackageError):
            self.stage()

        self.assertEqual(
            list((self.root / "staging").iterdir()),
            [],
        )

    def test_stage_missing_dependency_cleanup(self):
        from nord_thor.resolver import ResolutionError

        self.manifest["dependencies"] = {
            "missing-library": "1.0.0"
        }

        self.build()
        self.sign()

        with self.assertRaises(ResolutionError):
            self.stage()

        self.assertEqual(
            list((self.root / "staging").iterdir()),
            [],
        )

    def test_stage_reuses_installed_package(self):
        from nord_thor.inventory import PackageInventory

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        inventory.initialize()

        verified = self.verify()

        inventory.record_committed(
            verified["manifest"],
            verified["artifactSha256"],
        )

        before = inventory.installed()

        result = self.stage()

        self.assertEqual(result["plan"]["installCount"], 0)
        self.assertEqual(result["plan"]["reuseCount"], 1)
        self.assertEqual(result["artifacts"], [])

        self.assertEqual(inventory.installed(), before)

    def test_stage_rejects_insecure_directory(self):
        from nord_thor.staging import StagingError

        staging = self.root / "staging"
        staging.mkdir()
        staging.chmod(0o777)

        with self.assertRaises(StagingError):
            self.stage()

        self.assertEqual(list(staging.iterdir()), [])

    def test_stage_cli(self):
        from nord_thor.inventory import PackageInventory

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        inventory.initialize()

        staging = self.root / "staging"
        staging.mkdir(mode=0o700)

        process = subprocess.run(
            [
                sys.executable,
                "-m", "nord_thor.cli",
                "stage", str(self.package),
                "--signature", str(self.signature),
                "--public-key", str(self.public),
                "--publisher", "nord-software",
                "--inventory", str(inventory.path),
                "--staging-root", str(staging),
                "--architecture", "x86_64",
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        response = json.loads(process.stdout)

        self.assertEqual(response["state"], "staged")
        self.assertFalse(response["installationAuthorized"])
        self.assertEqual(inventory.installed(), [])


    def publisher_policy(self, key):
        from nord_thor.trust import PublisherTrustPolicy

        return PublisherTrustPolicy({
            "formatVersion": 1,
            "publishers": {
                "nord-software": {
                    "keys": [key],
                    "packages": ["nord-editor"],
                    "applications": ["nord.editor"],
                }
            },
        })

    def test_stage_trusted_publisher(self):
        verified = self.verify()

        policy = self.publisher_policy(
            verified["publisherKeySha256"]
        )

        result = self.stage(policy)

        self.assertTrue(
            result["publisherPolicyVerified"]
        )

        self.assertFalse(
            result["installationAuthorized"]
        )

    def test_stage_untrusted_publisher_cleanup(self):
        from nord_thor.trust import TrustError

        policy = self.publisher_policy("b" * 64)

        with self.assertRaises(TrustError):
            self.stage(policy)

        self.assertEqual(
            list((self.root / "staging").iterdir()),
            [],
        )

    def test_stage_without_system_trust(self):
        result = self.stage()

        self.assertFalse(
            result["publisherPolicyVerified"]
        )

        self.assertFalse(
            result["installationAuthorized"]
        )


    def review_fixture(self):
        verified = self.verify()

        policy = self.publisher_policy(
            verified["publisherKeySha256"]
        )

        return self.stage(policy), policy

    def review(self, staged, policy, approved=None):
        from nord_thor.inventory import PackageInventory
        from nord_thor.review import review_transaction

        return review_transaction(
            self.root / "staging",
            staged["transaction"],
            PackageInventory(
                self.root / "inventory.sqlite3"
            ),
            policy,
            "x86_64",
            approved_digest=approved,
        )

    def edit_receipt(self, staged, edit, rehash=False):
        from nord_thor.staging import canonical_json

        path = (
            Path(staged["directory"])
            / "receipt.json"
        )

        receipt = json.loads(path.read_text())

        edit(receipt)

        if rehash:
            receipt.pop("receiptSha256")

            receipt["receiptSha256"] = hashlib.sha256(
                canonical_json(receipt)
            ).hexdigest()

        path.write_text(json.dumps(receipt))

    def test_review_valid_transaction(self):
        staged, policy = self.review_fixture()

        reviewed = self.review(staged, policy)

        self.assertTrue(
            reviewed["transactionRevalidated"]
        )

        self.assertTrue(
            reviewed["publisherPolicyVerified"]
        )

        self.assertFalse(
            reviewed["approvalDigestMatched"]
        )

        self.assertFalse(
            reviewed["installationAuthorized"]
        )

        approved = self.review(
            staged,
            policy,
            staged["receiptSha256"],
        )

        self.assertTrue(
            approved["approvalDigestMatched"]
        )

        self.assertFalse(
            approved["installationAuthorized"]
        )

    def test_review_wrong_approval_digest(self):
        from nord_thor.review import ReviewError

        staged, policy = self.review_fixture()

        with self.assertRaises(ReviewError):
            self.review(staged, policy, "0" * 64)

    def test_review_modified_receipt(self):
        from nord_thor.review import ReviewError

        staged, policy = self.review_fixture()

        self.edit_receipt(
            staged,
            lambda receipt: receipt["plan"].update({
                "installCount": 99
            }),
        )

        with self.assertRaises(ReviewError):
            self.review(staged, policy)

    def test_review_rehashed_forged_plan(self):
        from nord_thor.review import ReviewError

        staged, policy = self.review_fixture()

        self.edit_receipt(
            staged,
            lambda receipt: receipt["plan"].update({
                "installCount": 99
            }),
            rehash=True,
        )

        with self.assertRaises(ReviewError):
            self.review(staged, policy)

    def test_review_revoked_publisher_key(self):
        from nord_thor.trust import TrustError

        staged, policy = self.review_fixture()

        replacement = self.publisher_policy("b" * 64)

        with self.assertRaises(TrustError):
            self.review(staged, replacement)

    def test_review_modified_artifact(self):
        staged, policy = self.review_fixture()

        artifact = (
            Path(staged["directory"])
            / staged["artifacts"][0]["path"]
        )

        artifact.write_bytes(
            artifact.read_bytes() + b"modified"
        )

        with self.assertRaises(PackageError):
            self.review(staged, policy)

    def test_review_rejects_unverified_reuse(self):
        from nord_thor.inventory import PackageInventory
        from nord_thor.review import ReviewError

        verified = self.verify()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        inventory.initialize()

        inventory.record_committed(
            verified["manifest"],
            verified["artifactSha256"],
        )

        staged, policy = self.review_fixture()

        with self.assertRaises(ReviewError):
            self.review(staged, policy)

    def test_review_changed_inventory(self):
        from nord_thor.inventory import PackageInventory
        from nord_thor.review import ReviewError

        staged, policy = self.review_fixture()

        verified = self.verify()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        inventory.record_committed(
            verified["manifest"],
            verified["artifactSha256"],
        )

        with self.assertRaises(ReviewError):
            self.review(staged, policy)

    def test_review_unsafe_artifact_path(self):
        from nord_thor.review import ReviewError

        staged, policy = self.review_fixture()

        self.edit_receipt(
            staged,
            lambda receipt: receipt["artifacts"][0].update({
                "path": "../../package.npkg"
            }),
            rehash=True,
        )

        with self.assertRaises(ReviewError):
            self.review(staged, policy)

    def test_review_without_staging_trust(self):
        from nord_thor.review import ReviewError

        verified = self.verify()

        policy = self.publisher_policy(
            verified["publisherKeySha256"]
        )

        staged = self.stage()

        with self.assertRaises(ReviewError):
            self.review(staged, policy)


    def record_verified_fixture(self):
        from nord_thor.inventory import PackageInventory

        verified = self.verify()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        inventory.initialize()

        inventory.record_committed(
            verified["manifest"],
            verified["artifactSha256"],
            publisher_key_sha256=(
                verified["publisherKeySha256"]
            ),
        )

        return verified

    def test_review_trusted_installed_root(self):
        self.record_verified_fixture()

        staged, policy = self.review_fixture()

        result = self.review(staged, policy)

        self.assertEqual(result["plan"]["installCount"], 0)
        self.assertEqual(result["plan"]["reuseCount"], 1)

        self.assertEqual(
            result["reusedPackagesPolicyVerified"], 1
        )

        self.assertTrue(
            result["requiresInstalledPayloadVerification"]
        )

        self.assertFalse(
            result["installationAuthorized"]
        )

    def test_review_revoked_installed_publisher(self):
        from nord_thor.trust import TrustError

        self.record_verified_fixture()

        staged, policy = self.review_fixture()

        replacement = self.publisher_policy("b" * 64)

        with self.assertRaises(TrustError):
            self.review(staged, replacement)

    def test_review_installed_shared_dependency(self):
        from nord_thor.trust import PublisherTrustPolicy

        original = dict(self.manifest)

        # Build and authenticate a separate library package.
        self.manifest.update({
            "package": "nord-toolkit",
            "type": "library",
            "applications": [],
        })

        self.build()
        self.sign()

        library = self.record_verified_fixture()

        # Restore the application and declare its dependency.
        self.manifest = original
        self.manifest["dependencies"] = {
            "nord-toolkit": "1.0.0"
        }

        self.build()
        self.sign()

        policy = PublisherTrustPolicy({
            "formatVersion": 1,
            "publishers": {
                "nord-software": {
                    "keys": [
                        library["publisherKeySha256"]
                    ],
                    "packages": [
                        "nord-editor",
                        "nord-toolkit",
                    ],
                    "applications": ["nord.editor"],
                }
            },
        })

        staged = self.stage(policy)
        reviewed = self.review(staged, policy)

        self.assertEqual(reviewed["plan"]["installCount"], 1)
        self.assertEqual(reviewed["plan"]["reuseCount"], 1)

        self.assertEqual(
            reviewed["reusedPackagesPolicyVerified"], 1
        )

        self.assertEqual(
            [
                item["package"]
                for item in reviewed["plan"]["packages"]
            ],
            ["nord-toolkit", "nord-editor"],
        )

        self.assertFalse(
            reviewed["installationAuthorized"]
        )


    def prepare(self, staged, policy, approved=None):
        from nord_thor.inventory import PackageInventory
        from nord_thor.preparation import prepare_transaction

        store = self.root / "prepared"
        store.mkdir(mode=0o700, exist_ok=True)

        return prepare_transaction(
            self.root / "staging",
            staged["transaction"],
            PackageInventory(
                self.root / "inventory.sqlite3"
            ),
            policy,
            "x86_64",
            store,
            approved_digest=(
                staged["receiptSha256"]
                if approved is None
                else approved
            ),
        )

    def test_prepare_authenticated_payload(self):
        from nord_thor.inventory import PackageInventory

        staged, policy = self.review_fixture()

        result = self.prepare(staged, policy)

        self.assertEqual(result["state"], "prepared")
        self.assertFalse(result["activated"])
        self.assertFalse(result["installationAuthorized"])
        self.assertEqual(len(result["packages"]), 1)

        package = result["packages"][0]

        directory = (
            Path(result["directory"])
            / package["directory"]
        )

        payload = directory / "payload/Editor.app/example"

        self.assertEqual(
            payload.read_bytes(),
            b"Thor authentication test",
        )

        self.assertEqual(
            payload.stat().st_mode & 0o777,
            0o444,
        )

        self.assertEqual(
            (directory / "package.npkg").read_bytes(),
            self.package.read_bytes(),
        )

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        self.assertEqual(inventory.installed(), [])

    def test_prepare_executable_payload(self):
        self.build(mode=0o755)
        self.sign()

        staged, policy = self.review_fixture()

        result = self.prepare(staged, policy)

        payload = (
            Path(result["directory"])
            / result["packages"][0]["directory"]
            / "payload/Editor.app/example"
        )

        self.assertEqual(
            payload.stat().st_mode & 0o777,
            0o555,
        )

    def test_prepare_wrong_approval_digest(self):
        from nord_thor.review import ReviewError

        staged, policy = self.review_fixture()

        with self.assertRaises(ReviewError):
            self.prepare(staged, policy, "0" * 64)

        self.assertEqual(
            list((self.root / "prepared").iterdir()),
            [],
        )

    def test_prepare_rejects_modified_artifact(self):
        staged, policy = self.review_fixture()

        artifact = (
            Path(staged["directory"])
            / staged["artifacts"][0]["path"]
        )

        artifact.write_bytes(
            artifact.read_bytes() + b"modified"
        )

        with self.assertRaises(PackageError):
            self.prepare(staged, policy)

        self.assertEqual(
            list((self.root / "prepared").iterdir()),
            [],
        )

    def test_prepare_detects_change_after_review(self):
        from unittest.mock import patch
        from nord_thor.review import review_transaction
        from nord_thor.preparation import PreparationError

        staged, policy = self.review_fixture()

        artifact = (
            Path(staged["directory"])
            / staged["artifacts"][0]["path"]
        )

        def review_then_modify(*args, **kwargs):
            result = review_transaction(*args, **kwargs)

            artifact.write_bytes(
                artifact.read_bytes() + b"modified"
            )

            return result

        with patch(
            "nord_thor.preparation.review_transaction",
            side_effect=review_then_modify,
        ):
            with self.assertRaises(PreparationError):
                self.prepare(staged, policy)

        self.assertEqual(
            list((self.root / "prepared").iterdir()),
            [],
        )

    def test_prepare_does_not_replace_transaction(self):
        from nord_thor.preparation import PreparationError

        staged, policy = self.review_fixture()

        first = self.prepare(staged, policy)

        with self.assertRaises(PreparationError):
            self.prepare(staged, policy)

        self.assertTrue(
            Path(first["directory"]).is_dir()
        )

    def test_prepare_preserves_reuse_requirement(self):
        self.record_verified_fixture()

        staged, policy = self.review_fixture()

        result = self.prepare(staged, policy)

        self.assertEqual(result["packages"], [])

        self.assertTrue(
            result["requiresInstalledPayloadVerification"]
        )

        self.assertFalse(result["activated"])
        self.assertFalse(result["installationAuthorized"])


    def commit(self, staged, policy, approve=None):
        from nord_thor.installation import commit_transaction

        return commit_transaction(
            self.root / "staging",
            staged["transaction"],
            self.root,
            policy,
            "x86_64",
            approve=(
                approve if approve is not None
                else lambda reviewed: True
            ),
        )

    def test_commit_package(self):
        from nord_thor.inventory import PackageInventory

        staged, policy = self.review_fixture()

        result = self.commit(staged, policy)

        self.assertEqual(result["state"], "committed")
        self.assertEqual(result["installedCount"], 1)
        self.assertFalse(result["activated"])

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        records = inventory.installed()

        self.assertEqual(len(records), 1)

        self.assertEqual(
            records[0]["manifest"],
            self.manifest,
        )

        payload = (
            self.root / "objects"
            / records[0]["artifactSha256"]
            / "payload/Editor.app/example"
        )

        self.assertEqual(
            payload.read_bytes(),
            b"Thor authentication test",
        )

    def test_commit_denied_approval(self):
        from nord_thor.installation import InstallationError
        from nord_thor.inventory import PackageInventory

        staged, policy = self.review_fixture()

        with self.assertRaises(InstallationError):
            self.commit(
                staged,
                policy,
                approve=lambda reviewed: False,
            )

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        self.assertEqual(inventory.installed(), [])
        self.assertEqual(
            list((self.root / "objects").iterdir()),
            [],
        )

    def test_commit_reuses_verified_payload(self):
        staged, policy = self.review_fixture()

        self.commit(staged, policy)

        second = self.stage(policy)
        result = self.commit(second, policy)

        self.assertEqual(result["installedCount"], 0)
        self.assertEqual(result["reuseCount"], 1)

        self.assertEqual(
            len(list((self.root / "objects").iterdir())),
            1,
        )

    def test_commit_rejects_modified_installed_payload(self):
        from nord_thor.installation import InstallationError

        staged, policy = self.review_fixture()

        self.commit(staged, policy)

        artifact = staged["artifacts"][0]["artifactSha256"]

        payload = (
            self.root / "objects" / artifact
            / "payload/Editor.app/example"
        )

        payload.chmod(0o644)
        payload.write_bytes(b"modified")
        payload.chmod(0o444)

        second = self.stage(policy)

        with self.assertRaises(InstallationError):
            self.commit(second, policy)

    def test_commit_rejects_missing_installed_payload(self):
        from nord_thor.installation import InstallationError

        staged, policy = self.review_fixture()

        self.commit(staged, policy)

        artifact = staged["artifacts"][0]["artifactSha256"]

        payload = (
            self.root / "objects" / artifact
            / "payload/Editor.app/example"
        )

        payload.unlink()

        second = self.stage(policy)

        with self.assertRaises(InstallationError):
            self.commit(second, policy)

    def test_commit_recovers_unindexed_object(self):
        import sqlite3

        from contextlib import closing
        from nord_thor.inventory import PackageInventory

        staged, policy = self.review_fixture()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        with closing(
            inventory.connect(writable=True)
        ) as database, database:
            database.execute("""
                CREATE TRIGGER fail_install
                BEFORE INSERT ON packages
                BEGIN
                    SELECT RAISE(ABORT, 'test failure');
                END
            """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.commit(staged, policy)

        self.assertEqual(inventory.installed(), [])

        self.assertEqual(
            len(list((self.root / "objects").iterdir())),
            1,
        )

        with closing(
            inventory.connect(writable=True)
        ) as database, database:
            database.execute("DROP TRIGGER fail_install")

        result = self.commit(staged, policy)

        self.assertEqual(result["installedCount"], 1)
        self.assertEqual(len(inventory.installed()), 1)

    def test_commit_detects_change_after_approval(self):
        from nord_thor.inventory import PackageInventory

        staged, policy = self.review_fixture()

        artifact = (
            Path(staged["directory"])
            / staged["artifacts"][0]["path"]
        )

        def approve(reviewed):
            artifact.write_bytes(
                artifact.read_bytes() + b"modified"
            )
            return True

        with self.assertRaises(PackageError):
            self.commit(staged, policy, approve=approve)

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        self.assertEqual(inventory.installed(), [])


    def build_native_application(self, identity="nord.editor"):
        import plistlib

        manifest = {
            "TypewriterID": identity,
            "CFBundleDisplayName": "Editor",
            "CFBundleShortVersionString": "1.0.0",
            "TypewriterExecution": {
                "environment": "nordos",
                "architecture": "amd64",
            },
            "NordOSRuntimeProfile": "isolated-graphical-v1",
        }

        files = {
            "payload/Editor.app/Contents/Info.plist": (
                plistlib.dumps(manifest),
                0o644,
            ),
            "payload/Editor.app/Contents/MacOS/launch": (
                b"#!/bin/sh\\nexit 0\\n",
                0o755,
            ),
        }

        checksums = {
            name: hashlib.sha256(data).hexdigest()
            for name, (data, mode) in files.items()
        }

        files["manifest.json"] = (
            json.dumps(self.manifest).encode(),
            0o644,
        )

        files["checksums.json"] = (
            json.dumps(checksums).encode(),
            0o644,
        )

        with tarfile.open(
            self.package,
            "w",
            format=tarfile.USTAR_FORMAT,
        ) as archive:

            for name, (data, mode) in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = mode

                archive.addfile(
                    member, io.BytesIO(data)
                )

        self.sign()

    def publication_fixture(self, identity="nord.editor"):
        self.build_native_application(identity)

        staged, policy = self.review_fixture()

        self.commit(staged, policy)

        return policy

    def publish_application(self, policy, approve=None):
        from nord_thor.publication import (
            publish_committed_application,
        )

        return publish_committed_application(
            self.root,
            "nord-editor",
            "1.0.0",
            "x86_64",
            policy,
            approve=(
                approve if approve is not None
                else lambda review: True
            ),
        )

    def test_publish_committed_application(self):
        import os

        from nord_user_api.publisher import verify_published

        policy = self.publication_fixture()

        result = self.publish_application(policy)

        self.assertEqual(result["state"], "published")
        self.assertEqual(result["application"], "nord.editor")

        self.assertFalse(result["userProvisioned"])
        self.assertFalse(
            result["systemInstallationAuthorized"]
        )

        receipt = verify_published(
            Path(result["publication"]),
            owner=os.geteuid(),
        )

        self.assertEqual(
            receipt["identity"]["id"],
            "nord.editor",
        )

    def test_publish_rejects_uncommitted_package(self):
        from nord_thor.publication import PublicationBridgeError

        self.build_native_application()

        staged, policy = self.review_fixture()

        with self.assertRaises(PublicationBridgeError):
            self.publish_application(policy)

    def test_publish_rejects_mismatched_identity(self):
        from nord_thor.publication import PublicationBridgeError

        policy = self.publication_fixture(
            identity="nord.impersonated"
        )

        with self.assertRaises(PublicationBridgeError):
            self.publish_application(policy)

    def test_publish_denied_approval(self):
        from nord_thor.publication import PublicationBridgeError

        policy = self.publication_fixture()

        with self.assertRaises(PublicationBridgeError):
            self.publish_application(
                policy,
                approve=lambda review: False,
            )

        applications = (
            self.root / "publication-sandbox"
            / "ApplicationSpace/NordOS/Applications"
        )

        self.assertEqual(
            list(applications.iterdir()),
            [],
        )

    def test_publish_rejects_modified_payload(self):
        from nord_thor.installation import InstallationError

        policy = self.publication_fixture()

        digest = self.verify()["artifactSha256"]

        launcher = (
            self.root / "objects" / digest
            / "payload/Editor.app/Contents/MacOS/launch"
        )

        launcher.chmod(0o755)
        launcher.write_bytes(b"modified")
        launcher.chmod(0o555)

        with self.assertRaises(InstallationError):
            self.publish_application(policy)

    def test_publish_does_not_overwrite_application(self):
        from nord_user_api.publication import PublicationError

        policy = self.publication_fixture()

        first = self.publish_application(policy)

        with self.assertRaises(PublicationError):
            self.publish_application(policy)

        self.assertTrue(
            Path(first["publication"]).is_dir()
        )

    def test_publish_and_provision_through_user_api(self):
        import os

        from unittest.mock import patch
        from nord_user_api.api import UserAPI
        from nord_user_api.discovery import provision

        policy = self.publication_fixture()

        result = self.publish_application(policy)

        home = Path(result["userSpace"])

        with patch(
            "nord_user_api.backends._TRUSTED_UID",
            os.geteuid(),
        ):
            api = UserAPI(
                home=home,
                application_space=result["applicationSpace"],
            )

            self.assertIn(
                "nord.editor",
                api.installed_applications(),
            )

            self.assertEqual(
                api.discover_applications(),
                [],
            )

            provision(
                api,
                "nord.editor",
                report=lambda message: None,
            )

            discovered = api.discover_applications()

            self.assertEqual(
                [app["id"] for app in discovered],
                ["nord.editor"],
            )

            pointers = list(
                (home / "Applications").glob("*.nord")
            )

            self.assertEqual(len(pointers), 1)

            self.assertEqual(
                json.loads(pointers[0].read_text()),
                {
                    "format": 1,
                    "application": "nord.editor",
                },
            )

            self.assertFalse(
                pointers[0].stat().st_mode & 0o111
            )


    def removal_fixture(self):
        policy = self.publication_fixture()
        result = self.publish_application(policy)
        return policy, result

    def remove_application(self, policy, provider=None):
        from nord_thor.approval import decision_response
        from nord_thor.removal_transaction import (
            remove_development_application,
        )

        return remove_development_application(
            self.root,
            "nord-editor",
            "1.0.0",
            "x86_64",
            policy,
            provider=provider or (
                lambda challenge:
                    decision_response(challenge, True)
            ),
        )

    def test_remove_preserves_documents_and_reinstall(self):
        import os
        from unittest.mock import patch
        from nord_thor.inventory import PackageInventory
        from nord_user_api.api import UserAPI
        from nord_user_api.discovery import provision

        policy, installed = self.removal_fixture()
        home = Path(installed["userSpace"])
        active = Path(installed["publication"])

        documents = home / "Documents"
        documents.mkdir(exist_ok=True)

        document = documents / "Lifecycle Test.txt"
        document.write_text("Preserve this document.")

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        with patch(
            "nord_user_api.backends._TRUSTED_UID",
            os.geteuid(),
        ):
            api = UserAPI(
                home=home,
                application_space=installed["applicationSpace"],
            )

            provision(
                api,
                "nord.editor",
                report=lambda message: None,
            )

            self.assertIn(
                "nord.editor", api.installed_applications()
            )

            result = self.remove_application(policy)

            self.assertEqual(result["state"], "removed")
            self.assertFalse(active.exists())
            self.assertEqual(inventory.installed(), [])
            self.assertEqual(api.discover_applications(), [])

            self.assertEqual(
                document.read_text(),
                "Preserve this document.",
            )

            staged, policy = self.review_fixture()
            self.commit(staged, policy)
            self.publish_application(policy)

            provision(
                api,
                "nord.editor",
                report=lambda message: None,
            )

            self.assertTrue(active.exists())
            self.assertEqual(len(inventory.installed()), 1)

            self.assertIn(
                "nord.editor",
                [app["id"] for app in api.discover_applications()],
            )

            self.assertEqual(
                document.read_text(),
                "Preserve this document.",
            )

    def test_remove_denial_preserves_installation(self):
        from nord_thor.approval import decision_response
        from nord_thor.removal import RemovalError
        from nord_thor.inventory import PackageInventory

        policy, installed = self.removal_fixture()

        with self.assertRaises(RemovalError):
            self.remove_application(
                policy,
                provider=lambda challenge:
                    decision_response(challenge, False),
            )

        self.assertTrue(
            Path(installed["publication"]).exists()
        )

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        self.assertEqual(len(inventory.installed()), 1)

    def test_remove_inventory_failure_rolls_back(self):
        from unittest.mock import patch
        from nord_thor.inventory import PackageInventory

        policy, installed = self.removal_fixture()

        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=RuntimeError("Simulated failure"),
        ):
            with self.assertRaises(RuntimeError):
                self.remove_application(policy)

        self.assertTrue(
            Path(installed["publication"]).exists()
        )

        self.assertFalse(
            (self.root / "removal-pending").exists()
        )

    def test_remove_interruption_before_commit(self):
        from unittest.mock import patch
        from nord_thor.inventory import PackageInventory
        from nord_thor.removal_transaction import (
            recover_development_removal,
        )

        policy, installed = self.removal_fixture()

        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.remove_application(policy)

        self.assertFalse(
            Path(installed["publication"]).exists()
        )

        result = recover_development_removal(self.root)

        self.assertEqual(result["state"], "rolled-back")
        self.assertTrue(
            Path(installed["publication"]).exists()
        )

    def test_remove_interruption_after_commit(self):
        from unittest.mock import patch
        from nord_thor.inventory import PackageInventory
        from nord_thor.removal_transaction import (
            recover_development_removal,
        )

        policy, installed = self.removal_fixture()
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
                self.remove_application(policy)

        result = recover_development_removal(self.root)

        self.assertEqual(result["state"], "removed")
        self.assertFalse(
            Path(installed["publication"]).exists()
        )

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        self.assertEqual(inventory.installed(), [])

    def test_remove_retains_only_transaction_metadata(self):
        from nord_thor.inventory import PackageInventory

        policy, installed = self.removal_fixture()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        record = inventory.installed()[0]
        artifact = self.root / "objects" / record["artifactSha256"]

        self.assertTrue(artifact.is_dir())

        result = self.remove_application(policy)

        self.assertEqual(result["state"], "removed")
        self.assertFalse(artifact.exists())
        self.assertFalse(Path(installed["publication"]).exists())
        self.assertEqual(inventory.installed(), [])

        history = Path(result["history"])

        self.assertEqual(
            {entry.name for entry in history.iterdir()},
            {"journal.json", "cleanup-authorized"},
        )

    def test_remove_restores_quarantined_package_object(self):
        from unittest.mock import patch
        from nord_thor.inventory import PackageInventory
        from nord_thor.removal_transaction import (
            recover_development_removal,
        )

        policy, installed = self.removal_fixture()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        record = inventory.installed()[0]
        artifact = self.root / "objects" / record["artifactSha256"]
        original_inode = artifact.stat().st_ino

        with patch.object(
            PackageInventory,
            "record_removed",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.remove_application(policy)

        self.assertFalse(artifact.exists())

        pending = self.root / "removal-pending"

        self.assertTrue((pending / "object").is_dir())

        result = recover_development_removal(self.root)

        self.assertEqual(result["state"], "rolled-back")
        self.assertEqual(artifact.stat().st_ino, original_inode)
        self.assertEqual(inventory.installed(), [record])
        self.assertTrue(Path(installed["publication"]).exists())
        self.assertFalse(pending.exists())

    def test_remove_resumes_interrupted_payload_cleanup(self):
        import shutil
        from unittest.mock import patch
        from nord_thor.inventory import PackageInventory
        from nord_thor.removal_transaction import (
            recover_development_removal,
        )

        policy, installed = self.removal_fixture()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        record = inventory.installed()[0]
        artifact = self.root / "objects" / record["artifactSha256"]

        pending = self.root / "removal-pending"
        retired = pending / Path(installed["publication"]).name
        original = shutil.rmtree

        def interrupted(path, *args, **kwargs):
            if Path(path) == retired:
                files = [
                    entry for entry in retired.rglob("*")
                    if entry.is_file() and not entry.is_symlink()
                ]

                self.assertTrue(files)
                files[0].unlink()
                raise KeyboardInterrupt

            return original(path, *args, **kwargs)

        with patch(
            "nord_thor.removal_transaction.shutil.rmtree",
            side_effect=interrupted,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.remove_application(policy)

        self.assertEqual(inventory.installed(), [])
        self.assertFalse(artifact.exists())
        self.assertTrue(retired.exists())
        self.assertTrue((pending / "cleanup-authorized").is_file())

        result = recover_development_removal(self.root)

        self.assertEqual(result["state"], "removed")
        self.assertFalse(pending.exists())
        self.assertFalse(artifact.exists())

        self.assertEqual(
            {entry.name for entry in Path(result["history"]).iterdir()},
            {"journal.json", "cleanup-authorized"},
        )

        self.assertEqual(
            recover_development_removal(self.root)["state"],
            "none",
        )

    def test_admin_publication_preparation(self):
        from nord_thor.inventory import PackageInventory
        from nord_thor.system_install import (
            prepare_committed_bundle,
        )

        policy = self.publication_fixture()

        inventory = PackageInventory(
            self.root / "inventory.sqlite3"
        )

        record = inventory.installed("nord-editor")[0]

        quarantine = self.root / "admin-quarantine"
        quarantine.mkdir(mode=0o700)

        snapshot, receipt = prepare_committed_bundle(
            record,
            self.root / "objects",
            quarantine,
            policy,
            "x86_64",
        )

        self.assertTrue(snapshot.is_dir())

        self.assertEqual(
            receipt["identity"]["id"],
            "nord.editor",
        )

    def test_admin_publication_identity_mismatch(self):
        from nord_thor.inventory import PackageInventory
        from nord_thor.system_install import (
            SystemInstallationError,
            prepare_committed_bundle,
        )

        policy = self.publication_fixture(
            identity="nord.impersonated"
        )

        record = PackageInventory(
            self.root / "inventory.sqlite3"
        ).installed("nord-editor")[0]

        quarantine = self.root / "admin-quarantine"
        quarantine.mkdir(mode=0o700)

        with self.assertRaises(SystemInstallationError):
            prepare_committed_bundle(
                record,
                self.root / "objects",
                quarantine,
                policy,
                "x86_64",
            )

        self.assertEqual(list(quarantine.iterdir()), [])

    def test_admin_publication_version_mismatch(self):
        from nord_thor.inventory import PackageInventory
        from nord_thor.system_install import (
            SystemInstallationError,
            prepare_committed_bundle,
        )

        self.manifest["version"] = "2.0.0"

        policy = self.publication_fixture()

        record = PackageInventory(
            self.root / "inventory.sqlite3"
        ).installed("nord-editor")[0]

        quarantine = self.root / "admin-quarantine"
        quarantine.mkdir(mode=0o700)

        with self.assertRaises(SystemInstallationError):
            prepare_committed_bundle(
                record,
                self.root / "objects",
                quarantine,
                policy,
                "x86_64",
            )

        self.assertEqual(list(quarantine.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
