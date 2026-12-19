"""Shared package inventory identity lookup."""

from .removal import RemovalError
from .resolver import package_identity


def matching_record(inventory, identity):
    matches = [
        record
        for record in inventory.installed(identity[0])
        if package_identity(record["manifest"]) == identity
    ]

    if len(matches) > 1:
        raise RemovalError("Ambiguous inventory state.")

    return matches[0] if matches else None
