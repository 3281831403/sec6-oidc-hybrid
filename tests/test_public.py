"""Public smoke tests for OIDC hybrid response validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from oidchybrid import hash_claim, verify_hybrid_response

ISSUER = "https://idp.example.com"
CLIENT = "web-app"
NONCE = "nonce-123"
CODE = "code-abc"
STATE = "state-xyz"
ACCESS = "access-token-1"
KEYS = {"k1": "s3cr3t"}


def encode(value):
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign(header, claims, secret="s3cr3t"):
    signing = encode(header) + "." + encode(claims)
    mac = hmac.new(secret.encode(), signing.encode("ascii"), hashlib.sha256).hexdigest()
    return signing + "." + mac


def claims(**overrides):
    value = {
        "iss": ISSUER,
        "aud": CLIENT,
        "sub": "alice",
        "exp": 1060,
        "iat": 990,
        "nonce": NONCE,
        "c_hash": hash_claim(CODE),
        "at_hash": hash_claim(ACCESS),
    }
    value.update(overrides)
    return value


def policy(**overrides):
    value = {
        "issuer": ISSUER,
        "client_id": CLIENT,
        "nonce": NONCE,
        "code": CODE,
        "state": STATE,
        "now": 1000,
        "keys": KEYS,
    }
    value.update(overrides)
    return value


def response(token, **overrides):
    value = {"id_token": token, "state": STATE, "code": CODE, "access_token": ACCESS}
    value.update(overrides)
    return value


def test_tampered_signature_is_refused():
    token = sign({"alg": "HS256", "kid": "k1"}, claims())
    head, body, mac = token.split(".")
    index = 32
    flipped = mac[:index] + ("0" if mac[index] != "0" else "1") + mac[index + 1 :]

    result = verify_hybrid_response(response(".".join([head, body, flipped])), policy())

    assert result["ok"] is False
    assert result["reason"] == "signature"


def test_algorithm_none_is_refused():
    token = sign({"alg": "none", "kid": "k1"}, claims())

    result = verify_hybrid_response(response(token), policy())

    assert result["ok"] is False
    assert result["reason"] == "alg"


def test_nonce_comparison_is_exact():
    token = sign({"alg": "HS256", "kid": "k1"}, claims(nonce=NONCE.upper()))

    result = verify_hybrid_response(response(token), policy())

    assert result["ok"] is False
    assert result["reason"] == "nonce"


def test_future_issued_at_is_refused():
    token = sign({"alg": "HS256", "kid": "k1"}, claims(iat=1100))

    result = verify_hybrid_response(response(token), policy())

    assert result["ok"] is False
    assert result["reason"] == "iat"


def test_wrong_code_hash_is_refused():
    token = sign({"alg": "HS256", "kid": "k1"}, claims(c_hash=hash_claim("other-code")))

    result = verify_hybrid_response(response(token), policy())

    assert result["ok"] is False
    assert result["reason"] == "c_hash"