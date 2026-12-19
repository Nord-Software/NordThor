"""Transaction-bound administrative authorization."""

import hashlib
import json
import secrets


class ApprovalError(ValueError):
    pass


OPERATIONS = frozenset({"install", "publish", "remove", "reclaim"})


def canonical(document):
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def create_challenge(review, operation):
    if operation not in OPERATIONS:
        raise ApprovalError("Unsupported authorization operation.")

    if not isinstance(review, dict):
        raise ApprovalError("Invalid transaction review.")

    snapshot = json.loads(canonical(review))

    envelope = {
        "version": 1,
        "operation": operation,
        "nonce": secrets.token_hex(32),
        "review": snapshot,
    }

    envelope["digest"] = hashlib.sha256(
        canonical(envelope)
    ).hexdigest()

    return envelope


def decision_response(challenge, approved):
    if type(approved) is not bool:
        raise ApprovalError("Invalid authorization decision.")

    return {
        "version": 1,
        "operation": challenge["operation"],
        "nonce": challenge["nonce"],
        "digest": challenge["digest"],
        "approved": approved,
    }


def validate_decision(challenge, response):
    if not isinstance(response, dict):
        return False

    if set(response) != {
        "version",
        "operation",
        "nonce",
        "digest",
        "approved",
    }:
        return False

    return (
        type(response["version"]) is int
        and response["version"] == 1
        and response["operation"] == challenge["operation"]
        and response["nonce"] == challenge["nonce"]
        and response["digest"] == challenge["digest"]
        and response["approved"] is True
    )


def authorize(review, operation, provider):
    """Request one decision from a trusted authority provider.

    The caller must establish the provider's administrative
    authority independently. A challenge is not a credential.
    """

    challenge = create_challenge(review, operation)

    # Keep the authoritative challenge separate from the
    # copy supplied to the presentation provider.
    presented = json.loads(canonical(challenge))

    try:
        response = provider(presented)

        if canonical(presented) != canonical(challenge):
            return False

        return validate_decision(challenge, response)

    except Exception:
        return False
