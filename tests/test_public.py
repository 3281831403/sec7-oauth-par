"""Public smoke tests for pushed authorization requests."""

from __future__ import annotations

import pytest

from oauthpar import (
    build_request_uri,
    is_expired,
    normalize_params,
    parse_request_uri,
    push_request,
    redeem_request,
)

CLIENT = {
    "client_id": "client-1",
    "authenticated": True,
    "redirect_uri": "https://rp.example/cb",
}
REDIRECT = "https://rp.example/cb"


def policy(**overrides):
    value = {"now": 1000, "lifetime": 60, "max_lifetime": 90}
    value.update(overrides)
    return value


def params(**overrides):
    value = {
        "response_type": "code",
        "client_id": "client-1",
        "redirect_uri": REDIRECT,
        "scope": "openid",
    }
    value.update(overrides)
    return value


def test_request_uri_round_trip_and_shape():
    urn = build_request_uri("req000001")

    assert urn == "urn:ietf:params:oauth:request_uri:req000001"
    assert parse_request_uri(urn) == "req000001"
    for bad in (
        "URN:ietf:params:oauth:request_uri:req000001",
        "urn:ietf:params:oauth:request_uri:short",
        "urn:ietf:params:oauth:request_uri:req 000001",
    ):
        with pytest.raises(ValueError):
            parse_request_uri(bad)


def test_parameters_are_flat_and_unique():
    assert normalize_params([("a", "1"), ("b", True), ("c", 7)]) == {
        "a": "1",
        "b": "true",
        "c": "7",
    }
    with pytest.raises(ValueError):
        normalize_params([("a", "1"), ("a", "2")])


def test_expiry_boundary_is_inclusive():
    record = {"expires_at": 1000}

    assert is_expired(record, 999) is False
    assert is_expired(record, 1000) is True


def test_redemption_is_bound_to_the_pushing_client():
    pushed = push_request(params(), CLIENT, policy(), {})
    state = {"requests": {pushed["identifier"]: {
        "params": params(),
        "client_id": "client-1",
        "redirect_uri": REDIRECT,
        "expires_at": 1060,
        "used": False,
    }}}
    wrong = redeem_request(pushed["request_uri"], "client-2", REDIRECT, policy(), state)
    assert wrong["reason"] == "client"

    right = redeem_request(pushed["request_uri"], "client-1", REDIRECT, policy(), state)
    assert right["ok"] is True
    assert right["params"]["response_type"] == "code"


def test_request_uri_is_single_use():
    state = {}
    pushed = push_request(params(), CLIENT, policy(), state)
    first = redeem_request(pushed["request_uri"], "client-1", REDIRECT, policy(), state)
    second = redeem_request(pushed["request_uri"], "client-1", REDIRECT, policy(), state)

    assert first["ok"] is True
    assert second["ok"] is False
    assert second["reason"] == "used"