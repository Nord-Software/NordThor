"""Offline, cache-first dependency resolution for the native system installer.

All paths originate in the protected Thor inbox or the committed object store.
Only the administrative caller can commit, authorize or publish anything.
"""
from contextlib import contextmanager, nullcontext
import hashlib
import tempfile
import json
from pathlib import Path

from .authentication import verify_package
from .dependency_store import DependencyStoreError, _installed_graph
from .installation import payload_inventory, verify_object
from .inventory import PackageInventory
from .native_dependencies import RUNTIME, _attach_runtime, _check_native, _library_files
from .resolver import package_identity, resolve_dependencies
from .staging import (
    MAX_TRANSACTION_BYTES, MAX_TRANSACTION_PACKAGES,
    stage_transaction, validate_staging_root,
)

ARCH = "x86_64"


def _require_library(policy, root, record):
    manifest = record["manifest"]
    if (manifest["type"] != "library" or manifest["architecture"] != ARCH
            or manifest["publisher"] != root["manifest"]["publisher"]
            or record["publisherKeySha256"] != root["publisherKeySha256"]):
        raise DependencyStoreError("Expected a native library signed by the application publisher.")
    policy.require_library_grant(record)


@contextmanager
def stage_application(package, inventory, staging, policy, protected_input):
    """Resolve from authenticated manifests. Only open missing library inputs."""
    archive, _, public_key, publisher = package
    root = policy.require(verify_package(*package, ARCH))
    manifest = root["manifest"]
    if (manifest["type"] != "application" or len(manifest["applications"]) != 1
            or manifest["architecture"] != ARCH):
        raise DependencyStoreError("Expected one native x86_64 application.")
    installed = inventory.installed()
    index = {package_identity(r["manifest"]): r for r in installed}
    inputs, candidates = [], []
    total = archive.stat().st_size
    pending = [manifest]
    seen = set()
    while pending:
        for name, version in sorted(pending.pop()["dependencies"].items()):
            identity = (name, version, ARCH)
            if identity in seen:
                continue
            seen.add(identity)
            if len(seen) >= MAX_TRANSACTION_PACKAGES:
                raise DependencyStoreError("Dependency graph exceeds transaction limit.")
            if identity in index:
                record = policy.require_installed(index[identity])
            else:
                if (name, version, "all") in index:
                    raise DependencyStoreError("Architecture-independent library is unsupported.")
                directory = archive.parent
                try:
                    for component in ("Libraries", name, version):
                        directory = directory / component
                        validate_staging_root(directory)
                    source = (protected_input(directory / (ARCH + ".npkg")),
                              protected_input(directory / (ARCH + ".npkg.sig")),
                              public_key, publisher)
                except FileNotFoundError as error:
                    raise DependencyStoreError(f"Missing signed library: {name} {version}") from error
                total += source[0].stat().st_size
                if total > MAX_TRANSACTION_BYTES:
                    raise DependencyStoreError("Dependency archives exceed transaction limit.")
                record = policy.require(verify_package(*source, ARCH))
                if package_identity(record["manifest"]) != identity:
                    raise DependencyStoreError("Library does not match its requested identity.")
                inputs.append(source)
                candidates.append(record)
            _require_library(policy, root, record)
            pending.append(record["manifest"])

    expected = resolve_dependencies(root, candidates, installed, ARCH)
    prior = index.get(package_identity(manifest))
    if prior and prior.get("publisherKeySha256") != root["publisherKeySha256"]:
        raise DependencyStoreError("Installed application signing key differs.")
    # A protected dependency transaction needs its transfer archives only
    # through commit. Keep the standalone installer's staging convention.
    work = (tempfile.TemporaryDirectory(dir=staging, prefix=".dependencies-")
            if seen else nullcontext(staging))
    with work as directory:
        staged = stage_transaction(package, inputs, inventory, Path(directory), ARCH, trust_policy=policy)
        if (staged["plan"] != expected
                or any(a["publisherKeySha256"] != root["publisherKeySha256"]
                       for a in staged["artifacts"])):
            raise DependencyStoreError("Staged dependencies differ from the verified request.")
        yield Path(directory), staged


def native_validator():
    """Reject unsupported payloads before committing a reusable package identity."""
    names = set()

    def validate(record, payload):
        if record["manifest"]["type"] == "application":
            children = list(payload.iterdir())
            if (len(children) != 1 or not children[0].is_dir()
                    or children[0].suffix != ".app" or (children[0] / RUNTIME).exists()):
                raise DependencyStoreError("Invalid application or reserved dependency path.")
            return
        for name, _ in _library_files(payload_inventory(payload)):
            if name in names:
                raise DependencyStoreError("Conflicting private library name: " + name)
            names.add(name)
            _check_native(payload / "lib" / name)

    return validate


def attach_committed(record, objects, scratch, bundle, policy, approved_plan):
    """Caller holds the installation lock. Rebuild the same lock for removal."""
    validate_staging_root(objects)
    inventory = PackageInventory(objects.parent / "inventory.sqlite3")
    manifest = record["manifest"]
    if approved_plan is None:
        # Removal also checks the rebuilt publication against its original digest.
        approved_plan = resolve_dependencies(record, [], inventory.installed(), ARCH,
                                             allow_committed_root=True)
    records, lock = _installed_graph(approved_plan, inventory, ARCH,
                                     manifest["applications"][0], policy)
    if (records[-1] != record or len(records) < 2
            or len(records) > MAX_TRANSACTION_PACKAGES):
        raise DependencyStoreError("Invalid committed application graph.")
    libraries = {}
    for library in records[:-1]:
        _require_library(policy, record, library)
        digest = library["artifactSha256"]
        source = objects / digest
        verify_object(source, library, policy, ARCH, scratch)
        libraries[digest] = payload_inventory(source / "payload")
    _attach_runtime(bundle, lock, libraries, lambda digest: objects / digest / "payload")


def publication_details(snapshot, receipt_digest):
    data = (Path(snapshot) / "payload.app" / RUNTIME / "lock.json").read_bytes()
    lock = json.loads(data)
    return {"receiptSha256": receipt_digest, "lockSha256": hashlib.sha256(data).hexdigest(),
            "root": lock["root"], "libraries": lock["libraries"]}
