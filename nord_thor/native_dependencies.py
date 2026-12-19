"""Bind verified native libraries to a native publication. No app code runs."""

import hashlib
import json
import os
import re
from pathlib import Path

from .dependency_store import DependencyStoreError, _provision_locked, _reflink
from .installation import payload_inventory

RUNTIME = Path("Contents/Runtime/Dependencies")
SHARED_NAME = re.compile(r"lib[A-Za-z0-9_.+-]+\.so(?:\.[0-9]+)*")


def _library_files(entries):
    # Initial native profile: flat libraries only. Do not make the package
    # layout or resolver order a search path, or silently shadow a library.
    if entries.get("lib") != ("directory",) or len(entries) <= 2:
        raise DependencyStoreError("Expected a library payload under lib/.")
    for path, measurement in entries.items():
        if path in (".", "lib"):
            continue
        name = Path(path).name
        if (measurement[0] != "file" or path != "lib/" + name
                or not SHARED_NAME.fullmatch(name)):
            raise DependencyStoreError("Unsupported native library layout.")
        yield name, measurement


def _check_native(path):
    # Basic ABI filter only. The loader validates the rest of the ELF image.
    with path.open("rb") as stream:
        header = stream.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or header[16:20] != b"\x03\x00\x3e\x00"):
        raise DependencyStoreError("Expected an x86_64 ELF shared object.")


def materialize_runtime(store, record, policy, commit, bundle):
    """Caller holds Thor's installation lock and owns a fresh extracted bundle."""
    if (os.geteuid() == 0 or not isinstance(commit, dict)
            or commit.get("state") != "committed"
            or commit.get("scope") != "development-store"
            or commit.get("developmentApprovalGranted") is not True):
        raise DependencyStoreError("Expected a development commit.")
    manifest = record["manifest"]
    tree, lock, libraries = _provision_locked(
        store / "staging", commit.get("transaction"), store, policy, "x86_64",
        application=manifest["applications"][0], approved_digest=commit.get("receiptSha256"),
    )
    pins = json.loads(lock)
    if (pins["root"]["artifactSha256"] != record["artifactSha256"]
            or not libraries or any(p["architecture"] != "x86_64" for p in pins["libraries"])):
        raise DependencyStoreError("Approval does not bind this native application.")

    _attach_runtime(bundle, lock, libraries, lambda digest: tree / "libraries" / digest)
    return {
        "lockSha256": hashlib.sha256(lock).hexdigest(),
        "receiptSha256": commit["receiptSha256"],
        "libraries": pins["libraries"],
    }


def _attach_runtime(bundle, lock, libraries, source_directory):
    """The caller supplies a verified payload for each pinned digest."""
    # The signed executable can use $ORIGIN/../Runtime/Dependencies/lib.
    # Each library uses $ORIGIN for its own private transitive dependencies.
    destination = bundle / RUNTIME
    if os.path.lexists(destination):
        raise DependencyStoreError("Bundle occupies the reserved dependency path.")
    destination.parent.mkdir(mode=0o755, exist_ok=True)
    destination.mkdir(mode=0o755)
    folder = destination / "lib"
    folder.mkdir(mode=0o755)
    expected = {".": ("directory",)}
    for digest, entries in libraries.items():
        for name, measurement in _library_files(entries):
            if name in expected:
                raise DependencyStoreError("Conflicting private library name: " + name)
            source = source_directory(digest) / "lib" / name
            _check_native(source)
            _reflink(source, folder / name, measurement[1])
            expected[name] = measurement
    if payload_inventory(folder) != expected:
        raise DependencyStoreError("Private library contents changed.")
    with (destination / "lock.json").open("xb") as output:
        output.write(lock)
        output.flush()
        os.fchmod(output.fileno(), 0o444)
