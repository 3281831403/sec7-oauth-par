"""OAuth 2.0 Pushed Authorization Requests: minting, storage and redemption.

A client pushes its authorization parameters on the back channel and receives a
request_uri. The resource must later redeem that handle exactly once, only for the
client and redirect URI that pushed it, and only before the short lifetime runs
out. Handles are opaque, fixed length and validated character by character.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

PREFIX = "urn:ietf:params:oauth:request_uri:"
ID_CHARS = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-"
)
MIN_ID_LENGTH = 8
MAX_ID_LENGTH = 128
REQUIRED_PARAMS = ("response_type", "client_id", "redirect_uri")


def _fail(reason):
    return {"ok": False, "reason": reason, "request_uri": None, "params": None}


def normalize_params(params):
    """Flatten parameters into a string map, refusing duplicates."""
    if isinstance(params, Mapping):
        items = list(params.items())
    elif isinstance(params, Sequence) and not isinstance(params, (str, bytes)):
        items = []
        for pair in params:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError("parameters must be key value pairs")
            items.append((pair[0], pair[1]))
    else:
        raise ValueError("parameters must be a mapping or pairs")
    if not items:
        raise ValueError("parameters must not be empty")
    out = {}
    for key, value in items:
        if not isinstance(key, str) or not key:
            raise ValueError("parameter names must be non-empty strings")
        if key in out:
            raise ValueError("parameter names must be unique")
        if isinstance(value, bool):
            out[key] = "true" if value else "false"
        elif isinstance(value, int):
            out[key] = str(value)
        elif isinstance(value, str):
            out[key] = value
        else:
            raise ValueError("parameter values must be scalars")
    return out


def parse_request_uri(value):
    """Return the opaque identifier carried by a pushed request urn."""
    if not isinstance(value, str) or not value:
        raise ValueError("request uri must be a non-empty string")
    if not value.startswith(PREFIX):
        raise ValueError("request uri must use the pushed request urn")
    identifier = value[len(PREFIX) :]
    if not MIN_ID_LENGTH <= len(identifier) <= MAX_ID_LENGTH:
        raise ValueError("request identifier length is out of range")
    if any(char not in ID_CHARS for char in identifier):
        raise ValueError("request identifier has invalid characters")
    return identifier


def build_request_uri(identifier):
    """Mint a request urn from an opaque identifier."""
    if not isinstance(identifier, str):
        raise ValueError("request identifier must be a string")
    urn = PREFIX + identifier
    parse_request_uri(urn)
    return urn


def is_expired(record, now):
    """A pushed request expires at the instant its lifetime is reached."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    expires_at = record.get("expires_at")
    if isinstance(expires_at, bool) or not isinstance(expires_at, int):
        raise ValueError("record needs an integer expiry")
    return now >= expires_at


def push_request(params, client, policy, state):
    """Store one pushed authorization request and return its handle."""
    if not isinstance(client, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("client and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    client_id = client.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client needs an identifier")
    if client.get("authenticated") is not True:
        return _fail("client")
    now = policy.get("now")
    lifetime = policy.get("lifetime")
    max_lifetime = policy.get("max_lifetime")
    for name, value in (("now", now), ("lifetime", lifetime), ("max_lifetime", max_lifetime)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"policy needs an integer {name}")

    try:
        normalized = normalize_params(params)
    except ValueError:
        return _fail("params")
    for name in REQUIRED_PARAMS:
        if name not in normalized:
            return _fail("params")
    if "request_uri" in normalized:
        return _fail("params")
    if normalized["client_id"] != client_id:
        return _fail("client")
    if normalized["redirect_uri"] != client.get("redirect_uri"):
        return _fail("redirect")
    if lifetime <= 0 or lifetime > max_lifetime:
        return _fail("lifetime")

    sequence = state.get("seq", 0)
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError("state seq must be an integer")
    sequence += 1
    state["seq"] = sequence
    identifier = f"req{sequence:06d}"
    requests = state.setdefault("requests", {})
    if not isinstance(requests, dict):
        raise ValueError("state requests must be a mapping")
    urn = build_request_uri(identifier)
    requests[identifier] = {
        "params": normalized,
        "client_id": client_id,
        "redirect_uri": normalized["redirect_uri"],
        "expires_at": now + lifetime,
        "used": False,
    }
    return {
        "ok": True,
        "reason": None,
        "request_uri": urn,
        "params": normalized,
        "identifier": identifier,
        "expires_at": now + lifetime,
    }


def redeem_request(request_uri, client_id, redirect_uri, policy, state):
    """Redeem a pushed request exactly once for the pushing client."""
    if not isinstance(policy, Mapping) or not isinstance(state, Mapping):
        raise ValueError("policy and state must be mappings")
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client identifier must be a non-empty string")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy needs an integer now")
    try:
        identifier = parse_request_uri(request_uri)
    except ValueError:
        return _fail("uri")
    requests = state.get("requests")
    if not isinstance(requests, Mapping):
        raise ValueError("state requests must be a mapping")
    record = requests.get(identifier)
    if record is None:
        return _fail("unknown")
    if is_expired(record, now):
        return _fail("expired")
    if record.get("client_id") != client_id:
        return _fail("client")
    if record.get("redirect_uri") != redirect_uri:
        return _fail("redirect")
    if record.get("used") is True:
        return _fail("used")
    record["used"] = True
    return {
        "ok": True,
        "reason": None,
        "request_uri": request_uri,
        "params": dict(record["params"]),
    }


def count_live(state, now):
    """Count unredeemed, unexpired pushed requests without mutating state."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    requests = state.get("requests", {})
    if not isinstance(requests, Mapping):
        raise ValueError("state requests must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    live = 0
    for record in requests.values():
        if record.get("used") is True or is_expired(record, now):
            continue
        live += 1
    return live


def prune(state, now):
    """Drop redeemed and expired pushed requests and report the count."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    requests = state.get("requests", {})
    if not isinstance(requests, dict):
        raise ValueError("state requests must be a mapping")
    removed = 0
    for identifier in sorted(requests):
        record = requests[identifier]
        if record.get("used") is True or is_expired(record, now):
            del requests[identifier]
            removed += 1
    return removed