"""Persistent native package inventory."""

import json
import os
import sqlite3

from contextlib import closing
from pathlib import Path

from .package import (
    SHA256,
    validate_manifest,
    valid_identifier,
)


SCHEMA_VERSION = 2


class InventoryError(ValueError):
    pass


class PackageInventory:

    def __init__(self, path):
        self.path = Path(path).absolute()

    def initialize(self):
        """Create a new inventory without replacing existing state."""

        descriptor = os.open(
            self.path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )

        os.close(descriptor)

        with closing(sqlite3.connect(self.path)) as database:
            with database:
                database.execute("BEGIN IMMEDIATE")

                database.execute("""
                    CREATE TABLE packages (
                        package TEXT NOT NULL,
                        version TEXT NOT NULL,
                        architecture TEXT NOT NULL,
                        manifest TEXT NOT NULL,
                        artifact_sha256 TEXT NOT NULL,
                        publisher_key_sha256 TEXT,
                        PRIMARY KEY (
                            package,
                            version,
                            architecture
                        )
                    )
                """)

                database.execute(
                    f"PRAGMA user_version = {SCHEMA_VERSION}"
                )

    def migrate(self):
        """Upgrade a legacy inventory without fabricating provenance."""

        with closing(sqlite3.connect(
            self.path.as_uri() + "?mode=rw",
            uri=True,
            timeout=10,
        )) as database:
            with database:
                database.execute("BEGIN IMMEDIATE")

                version = database.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]

                if version == SCHEMA_VERSION:
                    return False

                if version != 1:
                    raise InventoryError(
                        "Unsupported inventory schema."
                    )

                database.execute("""
                    ALTER TABLE packages
                    ADD COLUMN publisher_key_sha256 TEXT
                """)

                database.execute(
                    f"PRAGMA user_version = {SCHEMA_VERSION}"
                )

                return True

    def connect(self, writable=False):
        """Open an existing inventory without creating one."""

        mode = "rw" if writable else "ro"

        database = sqlite3.connect(
            self.path.as_uri() + f"?mode={mode}",
            uri=True,
            timeout=10,
        )

        try:
            version = database.execute(
                "PRAGMA user_version"
            ).fetchone()[0]

            if version != SCHEMA_VERSION:
                raise InventoryError(
                    "Unsupported inventory schema."
                )

            return database

        except Exception:
            database.close()
            raise

    def record_committed(
        self,
        manifest,
        artifact_sha256,
        *,
        publisher_key_sha256=None,
    ):
        """Record a completed installation.

        Reserved for trusted transaction infrastructure.
        This method does not perform or authorize installation.
        """

        validate_manifest(manifest)

        if (
            not isinstance(artifact_sha256, str)
            or not SHA256.fullmatch(artifact_sha256)
        ):
            raise InventoryError(
                "Invalid artifact checksum."
            )

        if publisher_key_sha256 is not None and (
            not isinstance(publisher_key_sha256, str)
            or not SHA256.fullmatch(publisher_key_sha256)
        ):
            raise InventoryError(
                "Invalid publisher key fingerprint."
            )

        identity = (
            manifest["package"],
            manifest["version"],
            manifest["architecture"],
        )

        encoded = json.dumps(
            manifest,
            sort_keys=True,
            separators=(",", ":"),
        )

        with closing(self.connect(writable=True)) as database:
            with database:
                database.execute("BEGIN IMMEDIATE")

                existing = database.execute("""
                    SELECT manifest, artifact_sha256,
                           publisher_key_sha256
                    FROM packages
                    WHERE package = ?
                      AND version = ?
                      AND architecture = ?
                """, identity).fetchone()

                if existing is not None:
                    if existing == (
                        encoded,
                        artifact_sha256,
                        publisher_key_sha256,
                    ):
                        return False

                    raise InventoryError(
                        "Conflicting installed package identity."
                    )

                database.execute("""
                    INSERT INTO packages (
                        package,
                        version,
                        architecture,
                        manifest,
                        artifact_sha256,
                        publisher_key_sha256
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    *identity,
                    encoded,
                    artifact_sha256,
                    publisher_key_sha256,
                ))

                return True

    def record_removed(
        self,
        package,
        version,
        architecture,
        *,
        expected_artifact_sha256,
    ):
        """Record an authorized package removal.

        Reserved for trusted transaction infrastructure.
        Does not authorize removal or modify application payloads.
        """

        if not valid_identifier(package):
            raise InventoryError("Invalid package identity.")

        if (
            not isinstance(expected_artifact_sha256, str)
            or not SHA256.fullmatch(expected_artifact_sha256)
        ):
            raise InventoryError("Invalid artifact checksum.")

        identity = (package, version, architecture)

        with closing(self.connect(writable=True)) as database:
            with database:
                database.execute("BEGIN IMMEDIATE")

                target = database.execute("""
                    SELECT artifact_sha256
                    FROM packages
                    WHERE package = ?
                      AND version = ?
                      AND architecture = ?
                """, identity).fetchone()

                if target is None:
                    raise InventoryError(
                        "Package is not installed."
                    )

                if target[0] != expected_artifact_sha256:
                    raise InventoryError(
                        "Installed artifact has changed."
                    )

                records = database.execute("""
                    SELECT package, version,
                           architecture, manifest
                    FROM packages
                """).fetchall()

                for name, release, arch, encoded in records:
                    manifest = json.loads(encoded)
                    validate_manifest(manifest)

                    if (
                        manifest["package"],
                        manifest["version"],
                        manifest["architecture"],
                    ) != (name, release, arch):
                        raise InventoryError(
                            "Invalid inventory record."
                        )

                    if (
                        manifest["dependencies"].get(package)
                        == version
                    ):
                        raise InventoryError(
                            f"Package required by {name}."
                        )

                removed = database.execute("""
                    DELETE FROM packages
                    WHERE package = ?
                      AND version = ?
                      AND architecture = ?
                      AND artifact_sha256 = ?
                """, (
                    *identity,
                    expected_artifact_sha256,
                ))

                if removed.rowcount != 1:
                    raise InventoryError(
                        "Package removal conflict."
                    )

                return True

    def installed(self, package=None):
        """Read installed package records without mutation."""

        if package is not None and not valid_identifier(package):
            raise InventoryError(
                "Invalid package identity."
            )

        query = """
            SELECT package, version, architecture,
                   manifest, artifact_sha256,
                   publisher_key_sha256
            FROM packages
        """

        arguments = ()

        if package is not None:
            query += " WHERE package = ?"
            arguments = (package,)

        query += """
            ORDER BY package, version, architecture
        """

        records = []

        with closing(self.connect()) as database:
            for row in database.execute(query, arguments):
                manifest = json.loads(row[3])

                validate_manifest(manifest)

                if (
                    (
                        manifest["package"],
                        manifest["version"],
                        manifest["architecture"],
                    ) != row[:3]
                    or not SHA256.fullmatch(row[4])
                ):
                    raise InventoryError(
                        "Invalid inventory record."
                    )

                record = {
                    "manifest": manifest,
                    "artifactSha256": row[4],
                }

                if row[5] is not None:
                    if (
                        not isinstance(row[5], str)
                        or not SHA256.fullmatch(row[5])
                    ):
                        raise InventoryError(
                            "Invalid publisher provenance."
                        )

                    record["publisherKeySha256"] = row[5]

                records.append(record)

        return records
