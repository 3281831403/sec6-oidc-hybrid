"""OIDC hybrid flow response validation.

The authorization endpoint of a hybrid flow returns an authorization code plus
an ID token that already carries binding claims for the code, the access token
and the state. This module validates that bundle without trusting the client.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping

_MISSING = object()


def _as_text(raw, label):
    if isinstance(raw, (bytes, bytearray)):
        try:
            return bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label} is not utf-8") from exc
    if isinstance(raw, str):
        return raw
    raise ValueError(f"{label} must be text")


def _b64url_decode(segment):
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("segment is not base64url") from exc


def _reject_duplicate_members(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate json member")
    return dict(pairs)


def _load_json_object(raw, label):
    try:
        value = json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not json") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a json object")
    return value


def parse_compact_token(token):
    """Split a compact token and decode its header and claim set."""
    if not isinstance(token, str):
        raise ValueError("token must be a compact string")
    parts = token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("compact token must have three segments")
    header = _load_json_object(_b64url_decode(parts[0]), "header")
    claims = _load_json_object(_b64url_decode(parts[1]), "payload")
    return {
        "header": header,
        "claims": claims,
        "signing_input": (parts[0] + "." + parts[1]).encode("ascii"),
        "signature": parts[2],
    }


def hash_claim(value):
    """Return the OIDC left-half SHA-256 hash claim for a value."""
    if not isinstance(value, str) or not value:
        raise ValueError("hash claim input must be a non-empty string")
    digest = hashlib.sha256(value.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode("ascii")


def _fail(reason):
    return {"ok": False, "reason": reason, "claims": None}


def _audiences(claims):
    aud = claims.get("aud")
    if isinstance(aud, str):
        return [aud] if aud else []
    if isinstance(aud, (list, tuple)) and all(isinstance(item, str) and item for item in aud):
        return list(aud)
    return []


def verify_hybrid_response(response, policy):
    """Validate an authorization-endpoint response of a hybrid flow."""
    if not isinstance(response, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("response and policy must be mappings")
    issuer = policy.get("issuer")
    client_id = policy.get("client_id")
    nonce = policy.get("nonce")
    code = policy.get("code")
    state = policy.get("state")
    if not all(isinstance(item, str) and item for item in (issuer, client_id, nonce, code, state)):
        raise ValueError("policy must carry issuer, client_id, nonce, code and state")
    now = policy.get("now", _MISSING)
    if now is _MISSING or isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    leeway = policy.get("leeway", 0)
    if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
        raise ValueError("leeway must be a non-negative integer")
    algorithms = list(policy.get("algorithms", ("HS256",)))
    keys = policy.get("keys")
    if not isinstance(keys, Mapping):
        raise ValueError("policy must carry a key mapping")

    try:
        token = parse_compact_token(response.get("id_token"))
    except ValueError:
        return _fail("malformed")
    header = token["header"]
    claims = token["claims"]

    if header.get("alg") not in algorithms:
        return _fail("alg")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in keys:
        return _fail("kid")
    secret = keys[kid]
    if not isinstance(secret, str) or not secret:
        return _fail("kid")
    expected = hmac.new(
        secret.encode("utf-8"), token["signing_input"], hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, token["signature"]):
        return _fail("signature")

    if response.get("state") != state:
        return _fail("state")

    token_issuer = claims.get("iss")
    if not isinstance(token_issuer, str) or token_issuer != issuer:
        return _fail("iss")

    audiences = _audiences(claims)
    if client_id not in audiences:
        return _fail("aud")
    authorized_party = claims.get("azp")
    if len(audiences) > 1 and authorized_party is None:
        return _fail("azp")
    if authorized_party is not None and authorized_party != client_id:
        return _fail("azp")

    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or token_nonce != nonce:
        return _fail("nonce")

    expiry = claims.get("exp")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        return _fail("exp")
    if expiry <= now:
        return _fail("exp")

    issued = claims.get("iat")
    if isinstance(issued, bool) or not isinstance(issued, int):
        return _fail("iat")
    if issued > now + leeway:
        return _fail("iat")

    max_age = policy.get("max_age")
    if max_age is not None:
        if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0:
            raise ValueError("max_age must be a non-negative integer")
        authenticated = claims.get("auth_time")
        if isinstance(authenticated, bool) or not isinstance(authenticated, int):
            return _fail("auth_time")
        if authenticated > now or now - authenticated > max_age:
            return _fail("auth_time")

    code_hash = claims.get("c_hash")
    if not isinstance(code_hash, str) or code_hash != hash_claim(code):
        return _fail("c_hash")

    access_token = response.get("access_token")
    if access_token is not None:
        if not isinstance(access_token, str) or not access_token:
            return _fail("malformed")
        at_hash = claims.get("at_hash")
        try:
            expected = hash_claim(access_token)
        except ValueError:
            return _fail("at_hash")
        if not isinstance(at_hash, str) or at_hash != expected:
            return _fail("at_hash")

    return {"ok": True, "reason": None, "claims": dict(claims)}