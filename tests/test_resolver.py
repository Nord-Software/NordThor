"""Validate deterministic native dependency resolution."""

import hashlib
import unittest

from nord_thor.resolver import (
    ResolutionError,
    resolve_dependencies,
)


class ResolverTests(unittest.TestCase):

    def record(
        self,
        package,
        version="1.0.0",
        dependencies=None,
        architecture="x86_64",
        application=False,
    ):
        manifest = {
            "formatVersion": 1,
            "package": package,
            "version": version,
            "publisher": "nord-software",
            "type": (
                "application"
                if application
                else "library"
            ),
            "architecture": architecture,
            "environment": "nordos",
            "dependencies": dependencies or {},
            "applications": (
                [package] if application else []
            ),
        }

        digest = hashlib.sha256(
            repr(manifest).encode()
        ).hexdigest()

        return {
            "manifest": manifest,
            "artifactSha256": digest,
            "authenticated": True,
            "integrityVerified": True,
        }

    def plan(self, root, candidates=(), installed=()):
        return resolve_dependencies(
            root,
            candidates,
            installed,
            "x86_64",
        )

    def root(self, dependencies=None):
        return self.record(
            "nord-write",
            dependencies=dependencies,
            application=True,
        )

    def test_standalone_application(self):
        result = self.plan(self.root())

        self.assertEqual(result["installCount"], 1)
        self.assertFalse(
            result["installationAuthorized"]
        )

    def test_dependency_order(self):
        root = self.root({
            "nord-toolkit": "1.0.0"
        })

        toolkit = self.record(
            "nord-toolkit",
            dependencies={"skia": "1.0.0"},
        )

        skia = self.record("skia")

        result = self.plan(root, [toolkit, skia])

        self.assertEqual(
            [item["package"] for item in result["packages"]],
            ["skia", "nord-toolkit", "nord-write"],
        )

    def test_installed_dependency_reused(self):
        root = self.root({
            "nord-toolkit": "1.0.0"
        })

        toolkit = self.record("nord-toolkit")

        result = self.plan(root, installed=[toolkit])

        self.assertEqual(result["reuseCount"], 1)
        self.assertEqual(result["installCount"], 1)

        self.assertEqual(
            result["packages"][0]["action"],
            "reuse",
        )

    def test_missing_dependency(self):
        root = self.root({
            "nord-toolkit": "1.0.0"
        })

        with self.assertRaises(ResolutionError):
            self.plan(root)

    def test_wrong_dependency_version(self):
        root = self.root({
            "nord-toolkit": "1.0.0"
        })

        toolkit = self.record(
            "nord-toolkit", "2.0.0"
        )

        with self.assertRaises(ResolutionError):
            self.plan(root, [toolkit])

    def test_multiple_dependency_versions(self):
        root = self.root({
            "library-a": "1.0.0",
            "library-b": "1.0.0",
        })

        a = self.record(
            "library-a",
            dependencies={"skia": "1.0.0"},
        )

        b = self.record(
            "library-b",
            dependencies={"skia": "2.0.0"},
        )

        result = self.plan(root, [
            a,
            b,
            self.record("skia", "1.0.0"),
            self.record("skia", "2.0.0"),
        ])

        versions = {
            item["version"]
            for item in result["packages"]
            if item["package"] == "skia"
        }

        self.assertEqual(
            versions, {"1.0.0", "2.0.0"}
        )

    def test_shared_dependency_deduplicated(self):
        root = self.root({
            "library-a": "1.0.0",
            "library-b": "1.0.0",
        })

        dependencies = [
            self.record(
                name,
                dependencies={"skia": "1.0.0"},
            )
            for name in ("library-a", "library-b")
        ]

        result = self.plan(root, [
            *dependencies,
            self.record("skia"),
        ])

        self.assertEqual(
            [
                item["package"]
                for item in result["packages"]
            ].count("skia"),
            1,
        )

    def test_circular_dependency(self):
        root = self.root({"library-a": "1.0.0"})

        a = self.record(
            "library-a",
            dependencies={"library-b": "1.0.0"},
        )

        b = self.record(
            "library-b",
            dependencies={"library-a": "1.0.0"},
        )

        with self.assertRaises(ResolutionError):
            self.plan(root, [a, b])

    def test_incompatible_dependency_architecture(self):
        root = self.root({"skia": "1.0.0"})

        skia = self.record(
            "skia",
            architecture="aarch64",
        )

        with self.assertRaises(ResolutionError):
            self.plan(root, [skia])

    def test_architecture_independent_dependency(self):
        root = self.root({"resources": "1.0.0"})

        resources = self.record(
            "resources",
            architecture="all",
        )

        result = self.plan(root, [resources])

        self.assertEqual(
            result["packages"][0]["architecture"],
            "all",
        )

    def test_native_architecture_preferred(self):
        root = self.root({"resources": "1.0.0"})

        result = self.plan(root, [
            self.record(
                "resources",
                architecture="all",
            ),
            self.record(
                "resources",
                architecture="x86_64",
            ),
        ])

        self.assertEqual(
            result["packages"][0]["architecture"],
            "x86_64",
        )

    def test_unauthenticated_candidate_rejected(self):
        root = self.root({"skia": "1.0.0"})

        skia = self.record("skia")
        skia["authenticated"] = False

        with self.assertRaises(ResolutionError):
            self.plan(root, [skia])

    def test_conflicting_artifact_rejected(self):
        root = self.root({"skia": "1.0.0"})

        first = self.record("skia")
        second = dict(first)

        second["artifactSha256"] = "b" * 64

        with self.assertRaises(ResolutionError):
            self.plan(root, [first, second])

    def test_existing_package_not_silently_replaced(self):
        root = self.root({"skia": "1.0.0"})

        installed = self.record("skia")
        candidate = dict(installed)

        candidate["artifactSha256"] = "b" * 64

        with self.assertRaises(ResolutionError):
            self.plan(
                root,
                [candidate],
                [installed],
            )

    def test_installed_root_reused(self):
        root = self.root()

        result = self.plan(root, installed=[root])

        self.assertEqual(result["installCount"], 0)
        self.assertEqual(result["reuseCount"], 1)


if __name__ == "__main__":
    unittest.main()
