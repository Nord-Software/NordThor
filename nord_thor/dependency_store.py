"""Materialize a pinned dependency tree from Thor's development store.

Run after commit_transaction, before discarding the staged receipt. The
caller supplies the approved digest. This module has no authority to publish,
activate or launch an application and must never run as a privileged service.
"""

import fcntl
import hashlib
import hmac
import os
import stat
import tempfile
from pathlib import Path

from .installation import (
    InstallationError, installation_lock, payload_inventory, verify_object,
)
from .inventory import PackageInventory
from .package import SHA256, valid_identifier
from .resolver import resolve_dependencies
from .review import TRANSACTION_ID, read_receipt
from .staging import canonical_json, sync_directory, validate_staging_root


class DependencyStoreError(InstallationError):
    """The requested dependency environment cannot be safely materialized."""


def _private_file(path, *, mode=None):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o7077
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
        raise DependencyStoreError("Unsafe environment metadata.")
    return info


def _pinned_graph(receipt, inventory, architecture, application, trust_policy):
    # Re-resolving against the full inventory could silently replace an
    # approved 'all' package with a native build installed at a later date.
    if receipt["publisherPolicyVerified"] is not True:
        raise DependencyStoreError("Expected a trusted plan for this architecture.")
    return _installed_graph(receipt["plan"], inventory, architecture, application, trust_policy)


def _installed_graph(plan, inventory, architecture, application, trust_policy):
    """Match exact signed records and construct a deterministic lock. No writes."""
    if (not isinstance(plan, dict)
            or plan.get("architecture") != architecture
            or not isinstance(plan.get("packages"), list)
            or not plan["packages"]):
        raise DependencyStoreError("Expected a trusted plan for this architecture.")

    installed = {record["artifactSha256"]: record for record in inventory.installed()}
    records = []
    approved = []
    for item in plan["packages"]:
        if (not isinstance(item, dict) or item.get("action") not in ("install", "reuse")
                or not isinstance(item.get("artifactSha256"), str)):
            raise DependencyStoreError("Invalid package in reviewed plan.")
        record = installed.get(item["artifactSha256"])
        if record is None:
            raise DependencyStoreError("Approved artifact is missing from the store.")
        trust_policy.require_installed(record)
        records.append(record)
        approved.append(dict(item, action="reuse"))

    root = records[-1]["manifest"]
    if (root["type"] != "application" or application not in root["applications"]
            or root["environment"] != "nordos"):
        raise DependencyStoreError("Application does not match the approved root.")
    if any(r["manifest"]["type"] != "library"
           or r["manifest"]["environment"] != root["environment"]
           for r in records[:-1]):
        raise DependencyStoreError("Only native libraries may be dependencies.")

    resolved = resolve_dependencies(
        records[-1], [], records, architecture, allow_committed_root=True,
    )
    if (plan.get("root") != resolved["root"] or approved != resolved["packages"]):
        raise DependencyStoreError("Dependency graph differs from the approved plan.")

    # Omit transaction IDs and install/reuse decisions from the generation.
    # The same signed closure always maps to the same immutable identity.
    pins = []
    for record, item in zip(records, approved):
        pin = {k: v for k, v in item.items() if k != "action"}
        pin["publisherKeySha256"] = record["publisherKeySha256"]
        pins.append(pin)
    lock = canonical_json({
        "formatVersion": 1, "application": application,
        "environment": root["environment"], "architecture": architecture,
        "root": pins[-1], "libraries": pins[:-1],
    }) + b"\n"
    return records, lock


def _reflink(source, target, mode):
    # Linux FICLONE on NordOS x86_64 and aarch64. A failed clone must abort
    # the generation. A hard link would let one write change both files.
    with open(source, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW)) as src:
        with target.open("xb") as dst:
            fcntl.ioctl(dst.fileno(), getattr(fcntl, "FICLONE", 0x40049409), src.fileno())
            os.fchmod(dst.fileno(), mode)
            os.fsync(dst.fileno())


def _clone_tree(source, target, entries):
    directories = []
    for name, entry in entries.items():
        destination = target / name
        if entry[0] == "directory":
            destination.mkdir(mode=0o700)
            directories.append(destination)
        else:
            _reflink(source / name, destination, entry[1])
    for directory in reversed(directories):
        sync_directory(directory)


def _check_tree(tree, lock, libraries):
    validate_staging_root(tree)
    if {p.name for p in tree.iterdir()} != {"lock.json", "libraries"}:
        raise DependencyStoreError("Unexpected dependency environment contents.")
    metadata = tree / "lock.json"
    if (_private_file(metadata, mode=0o400).st_size != len(lock)
            or metadata.read_bytes() != lock):
        raise DependencyStoreError("Dependency lock mismatch.")
    folder = tree / "libraries"
    validate_staging_root(folder)
    if {p.name for p in folder.iterdir()} != set(libraries):
        raise DependencyStoreError("Dependency set mismatch.")
    for digest, entries in libraries.items():
        validate_staging_root(folder / digest)
        if payload_inventory(folder / digest) != entries:
            raise DependencyStoreError("Dependency environment integrity mismatch.")


def provision_environment(staging_root, transaction, store, trust_policy,
                          architecture, *, application, approved_digest):
    """Return the verified generation path, without selecting an active version.

    Use the transaction and receiptSha256 from an approved commit. If cloning
    fails the committed objects remain available for retry. All writers use
    Thor's installation lock. Caller-owned directories are for development only.
    """
    if os.geteuid() == 0:
        raise DependencyStoreError("Development provisioning must not run as root.")
    store = Path(store).absolute()
    validate_staging_root(store)
    with installation_lock(store):
        return _provision_locked(
            staging_root, transaction, store, trust_policy, architecture,
            application=application, approved_digest=approved_digest,
        )[0]


def _provision_locked(staging_root, transaction, store, trust_policy, architecture,
                      *, application, approved_digest):
    """Caller holds installation_lock. Return the verified tree and measurements."""
    if os.geteuid() == 0:
        raise DependencyStoreError("Development provisioning must not run as root.")
    if (not valid_identifier(application) or not isinstance(transaction, str)
            or not TRANSACTION_ID.fullmatch(transaction)
            or not isinstance(approved_digest, str) or not SHA256.fullmatch(approved_digest)):
        raise DependencyStoreError("Invalid environment request.")

    store = Path(store).absolute()
    stage = Path(staging_root).absolute()
    validate_staging_root(store)
    validate_staging_root(stage)
    validate_staging_root(stage / transaction)
    receipt = read_receipt(stage / transaction)
    if not hmac.compare_digest(receipt["receiptSha256"], approved_digest):
        raise DependencyStoreError("Approval does not match this receipt.")

    inventory = PackageInventory(store / "inventory.sqlite3")
    _private_file(inventory.path)
    objects = store / "objects"
    validate_staging_root(objects)
    records, lock = _pinned_graph(
        receipt, inventory, architecture, application, trust_policy,
    )
    generation = hashlib.sha256(lock).hexdigest()
    with tempfile.TemporaryDirectory(prefix=".provision-", dir=store) as work:
        scratch = Path(work)
        libraries = {}
        for record in records:
            digest = record["artifactSha256"]
            obj = objects / digest
            verify_object(obj, record, trust_policy, architecture, scratch)
            if record["manifest"]["type"] == "library":
                libraries[digest] = payload_inventory(obj / "payload")

        parent = store
        for name in ("environments", "nordos", architecture, application):
            child = parent / name
            child.mkdir(mode=0o700, exist_ok=True)
            validate_staging_root(child)
            sync_directory(parent)
            parent = child
        final = parent / generation
        if final.is_symlink() or final.exists():
            _check_tree(final, lock, libraries)
            return final, lock, libraries

        tree = scratch / "tree"
        tree.mkdir(mode=0o700)
        folder = tree / "libraries"
        folder.mkdir(mode=0o700)
        for digest, entries in libraries.items():
            _clone_tree(objects / digest / "payload", folder / digest, entries)
        sync_directory(folder)
        with (tree / "lock.json").open("xb") as output:
            output.write(lock)
            output.flush()
            os.fchmod(output.fileno(), 0o400)
            os.fsync(output.fileno())
        _check_tree(tree, lock, libraries)
        sync_directory(tree)
        os.rename(tree, final)
        sync_directory(parent)
        return final, lock, libraries
