"""Encode only verified native graphs for the protected compositor channel."""

import hashlib
from dataclasses import dataclass

from .approval import ApprovalError, canonical
from .package import SHA256, valid_identifier, valid_version
from .staging import MAX_TRANSACTION_PACKAGES, canonical_json

MAX_PACKET = 24576


def require(condition):
    if not condition:
        raise ApprovalError("Invalid protected dependency review.")


def digest(value):
    require(isinstance(value, str) and SHA256.fullmatch(value))
    return value


@dataclass(frozen=True)
class Review:
    fields: tuple
    binding: bytes


def dependency_review(challenge):
    """Return None only for a legacy single-package decision."""
    try:
        return _review(challenge)
    except (KeyError, TypeError, IndexError, AttributeError) as error:
        raise ApprovalError("Incomplete protected dependency review.") from error


def _review(challenge):
    operation = challenge["operation"]
    review = challenge["review"]
    installing = operation == "install"
    if installing:
        require("dependencyEnvironment" not in review)
        plan = review["plan"]
        packages = plan["packages"]
        require(isinstance(packages, list) and 1 <= len(packages) <= MAX_TRANSACTION_PACKAGES)
        if len(packages) == 1:
            require(not packages[0].get("dependencies"))
            return None
        require(review["publisherPolicyVerified"] is True
                and review["transactionRevalidated"] is True and plan["architecture"] == "x86_64")
        root = packages[-1]
        require(plan["root"] == {k: root[k] for k in ("package", "version", "architecture")})
        proof = receipt = digest(review["receiptSha256"])
    else:
        require(operation == "publish")
        if "dependencyEnvironment" not in review:
            return None
        env = review["dependencyEnvironment"]
        root = env["root"]
        require(isinstance(env["libraries"], list)
                and 1 <= len(env["libraries"]) < MAX_TRANSACTION_PACKAGES)
        packages = [*env["libraries"], root]
        receipt = digest(env["receiptSha256"])
        proof = digest(review["publicationSha256"])
        require(root["applications"] == [review["application"]]
                and all(root[key] == review[key] for key in ("publisher", "version", "artifactSha256")))
        lock = {"formatVersion": 1, "application": review["application"],
                "environment": "nordos", "architecture": "x86_64",
                "root": root, "libraries": env["libraries"]}
        require(hashlib.sha256(canonical_json(lock) + b"\n").hexdigest() == digest(env["lockSha256"]))

    require(len(root["applications"]) == 1 and valid_identifier(root["applications"][0])
            and valid_identifier(root["publisher"]))
    application = root["applications"][0]
    seen, needed, records, rows = {}, set(), [], []
    for item in packages:
        is_root = item is root
        package, version = item["package"], item["version"]
        artifact = digest(item["artifactSha256"])
        require(valid_identifier(package) and valid_version(version)
                and item["architecture"] == "x86_64" and item["publisher"] == root["publisher"]
                and item["type"] == ("application" if is_root else "library")
                and item["applications"] == ([application] if is_root else [])
                and (package, version) not in seen and artifact not in seen.values())
        if installing:
            action = item["action"]
            require(action in ("install", "reuse"))
        else:
            require(digest(item["publisherKeySha256"]) == root["publisherKeySha256"]
                    and "action" not in item)
            action = "private"
        edges = item["dependencies"]
        require(isinstance(edges, list) and len(edges) < MAX_TRANSACTION_PACKAGES)
        direct = set()
        for edge in edges:
            identity = (edge["package"], edge["version"])
            require(edge["architecture"] == "x86_64" and identity in seen
                    and seen[identity] == edge["artifactSha256"]
                    and edge["package"] not in direct and edge["package"] != package)
            direct.add(edge["package"])
            needed.add(identity)
        if not is_root:
            rows.extend((action, package, version, artifact))
            seen[package, version] = artifact
        records.append({k: v for k, v in item.items() if k not in ("action", "publisherKeySha256")})
    # Every edge must point backward, and every library must be reachable.
    require(needed == set(seen))
    if installing:
        require(type(plan["installCount"]) is int and type(plan["reuseCount"]) is int
                and plan["installCount"] == sum(p["action"] == "install" for p in packages)
                and plan["reuseCount"] == sum(p["action"] == "reuse" for p in packages))

    fields = (application, root["publisher"], root["version"], root["package"],
              root["artifactSha256"], root["action"] if installing else "private",
              proof, str(len(seen)), *rows)
    return Review(fields, canonical([receipt, records]))


def encode(challenge, account, review, *, preview=False):
    """The preview uses a distinct channel mode and cannot submit credentials."""
    require(review is not None and type(challenge["version"]) is int and challenge["version"] == 1)
    envelope = {key: challenge[key] for key in ("version", "nonce", "review", "operation")}
    require(hashlib.sha256(canonical(envelope)).hexdigest() == digest(challenge["digest"]))
    packet = "\n".join((
        "NORD-AUTH-PREVIEW-3" if preview else "NORD-AUTH-REQUEST-3",
        digest(challenge["nonce"]), challenge["digest"], account,
        challenge["operation"].capitalize(), *review.fields,
    )).encode("ascii")
    require(len(packet) <= MAX_PACKET)
    return packet
