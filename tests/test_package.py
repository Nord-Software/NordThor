import hashlib
import io
import json
import tarfile
import tempfile
import unittest

from pathlib import Path

from nord_thor.package import (
    PackageError,
    inspect_package,
)


class PackageTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.path = (
            Path(temporary.name) / "editor.npkg"
        )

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

        self.name = "payload/Editor.app/example"
        self.content = b"Native application fixture"

    def build(
        self,
        name=None,
        kind=tarfile.REGTYPE,
        corrupt=False,
        duplicate=False,
    ):
        name = name or self.name

        checksums = {
            name: hashlib.sha256(
                self.content
            ).hexdigest()
        }

        if corrupt:
            checksums[name] = "0" * 64

        def add(archive, name, content):
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            entry.mode = 0o644

            archive.addfile(
                entry, io.BytesIO(content)
            )

        with tarfile.open(
            self.path,
            "w",
            format=tarfile.USTAR_FORMAT,
        ) as archive:
            add(
                archive,
                "manifest.json",
                json.dumps(self.manifest).encode(),
            )

            add(
                archive,
                "checksums.json",
                json.dumps(checksums).encode(),
            )

            if kind == tarfile.REGTYPE:
                add(archive, name, self.content)

                if duplicate:
                    add(archive, name, self.content)
            else:
                entry = tarfile.TarInfo(name)
                entry.type = kind
                entry.linkname = "/etc/passwd"
                archive.addfile(entry)

    def inspect(self):
        return inspect_package(self.path, "x86_64")

    def test_valid_package(self):
        self.build()

        result = self.inspect()

        self.assertEqual(
            result["manifest"], self.manifest
        )

        self.assertTrue(result["integrityVerified"])
        self.assertFalse(result["authenticated"])
        self.assertFalse(
            result["installationAuthorized"]
        )

    def test_wrong_architecture(self):
        self.manifest["architecture"] = "aarch64"
        self.build()

        with self.assertRaises(PackageError):
            self.inspect()

    def test_invalid_identity(self):
        self.manifest["package"] = "../editor"
        self.build()

        with self.assertRaises(PackageError):
            self.inspect()

    def test_checksum_mismatch(self):
        self.build(corrupt=True)

        with self.assertRaises(PackageError):
            self.inspect()

    def test_path_traversal(self):
        self.build("payload/../../outside")

        with self.assertRaises(PackageError):
            self.inspect()

    def test_absolute_path(self):
        self.build("/etc/passwd")

        with self.assertRaises(PackageError):
            self.inspect()

    def test_symlink_rejected(self):
        self.build(kind=tarfile.SYMTYPE)

        with self.assertRaises(PackageError):
            self.inspect()

    def test_hardlink_rejected(self):
        self.build(kind=tarfile.LNKTYPE)

        with self.assertRaises(PackageError):
            self.inspect()

    def test_duplicate_entry(self):
        self.build(duplicate=True)

        with self.assertRaises(PackageError):
            self.inspect()

    def test_library_package(self):
        self.manifest["type"] = "library"
        self.manifest["applications"] = []
        self.build()

        result = self.inspect()

        self.assertEqual(
            result["manifest"]["applications"], []
        )

    def test_self_dependency(self):
        self.manifest["dependencies"] = {
            "nord-editor": "1.0.0"
        }

        self.build()

        with self.assertRaises(PackageError):
            self.inspect()

    def test_unsupported_format(self):
        self.manifest["formatVersion"] = 2
        self.build()

        with self.assertRaises(PackageError):
            self.inspect()


if __name__ == "__main__":
    unittest.main()
