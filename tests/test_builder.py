"""Validate developer package construction and signing."""

import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

from pathlib import Path

from nord_thor.builder import (
    BuildError,
    build_package,
    sign_package,
)

from nord_thor.authentication import verify_package
from nord_thor.package import PackageError, inspect_package


class BuilderTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.payload = self.root / "payload"
        self.payload.mkdir()

        self.bundle = self.payload / "Editor.app"
        self.bundle.mkdir()

        self.launcher = self.bundle / "launch"
        self.launcher.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.launcher.chmod(0o755)

        self.resource = self.bundle / "resource.txt"
        self.resource.write_text("Nord package resource")

        self.package = self.root / "editor.npkg"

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

    def build(self):
        return build_package(
            self.manifest,
            self.payload,
            self.package,
        )

    def generate_keys(self):
        private = self.root / "private.pem"
        public = self.root / "public.pem"

        for arguments in (
            [
                "genpkey",
                "-algorithm", "ED25519",
                "-out", str(private),
            ],
            [
                "pkey",
                "-in", str(private),
                "-pubout",
                "-out", str(public),
            ],
        ):
            subprocess.run(
                ["/usr/bin/openssl", *arguments],
                capture_output=True,
                check=True,
            )

        return private, public

    def test_build_valid_package(self):
        result = self.build()

        self.assertEqual(result["state"], "built")
        self.assertTrue(result["integrityVerified"])

        inspected = inspect_package(self.package)

        self.assertEqual(
            inspected["manifest"],
            self.manifest,
        )

        self.assertEqual(inspected["payloadFiles"], 2)

    def test_reproducible_build(self):
        self.build()

        second = self.root / "second.npkg"

        os.utime(self.resource, (123456789, 123456789))

        build_package(
            self.manifest,
            self.payload,
            second,
        )

        self.assertEqual(
            self.package.read_bytes(),
            second.read_bytes(),
        )

    def test_executable_permissions_preserved(self):
        self.build()

        with tarfile.open(self.package, "r:") as archive:
            launcher = archive.getmember(
                "payload/Editor.app/launch"
            )

            resource = archive.getmember(
                "payload/Editor.app/resource.txt"
            )

            self.assertEqual(launcher.mode, 0o755)
            self.assertEqual(resource.mode, 0o644)

    def test_symlink_rejected(self):
        (self.bundle / "link").symlink_to(
            self.resource
        )

        with self.assertRaises(BuildError):
            self.build()

        self.assertFalse(self.package.exists())

    def test_directory_symlink_rejected(self):
        (self.payload / "linked.app").symlink_to(
            self.bundle,
            target_is_directory=True,
        )

        with self.assertRaises(BuildError):
            self.build()

        self.assertFalse(self.package.exists())

    def test_existing_package_not_overwritten(self):
        self.build()

        original = self.package.read_bytes()

        with self.assertRaises(FileExistsError):
            self.build()

        self.assertEqual(
            self.package.read_bytes(),
            original,
        )

    def test_output_inside_payload_rejected(self):
        with self.assertRaises(BuildError):
            build_package(
                self.manifest,
                self.payload,
                self.payload / "inside.npkg",
            )

    def test_sign_and_verify(self):
        self.build()

        private, public = self.generate_keys()

        signed = sign_package(
            self.package,
            private,
        )

        self.assertEqual(signed["state"], "signed")

        verified = verify_package(
            self.package,
            signed["signature"],
            public,
            "nord-software",
            "x86_64",
        )

        self.assertTrue(verified["authenticated"])
        self.assertFalse(
            verified["installationAuthorized"]
        )

    def test_existing_signature_not_overwritten(self):
        self.build()

        private, _ = self.generate_keys()

        first = sign_package(self.package, private)

        signature = Path(first["signature"])
        original = signature.read_bytes()

        with self.assertRaises(FileExistsError):
            sign_package(self.package, private)

        self.assertEqual(
            signature.read_bytes(),
            original,
        )

    def test_cli_build_and_sign(self):
        manifest = self.root / "manifest.json"

        manifest.write_text(
            json.dumps(self.manifest)
        )

        private, _ = self.generate_keys()

        for arguments, state in (
            (
                [
                    "build",
                    str(manifest),
                    str(self.payload),
                    "--output", str(self.package),
                ],
                "built",
            ),
            (
                [
                    "sign", str(self.package),
                    "--private-key", str(private),
                ],
                "signed",
            ),
        ):
            result = subprocess.run(
                [
                    sys.executable,
                    "-m", "nord_thor.cli",
                    *arguments,
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            self.assertEqual(
                json.loads(result.stdout)["state"],
                state,
            )


if __name__ == "__main__":
    unittest.main()
