"""OIDC hybrid flow response validation.

The authorization endpoint of a hybrid flow returns an authorization code plus
an ID token that already carries binding claims for the code, the access token
and the state. This module validates that bundle without trusting the client.

Validation runs in a fixed order and stops at the first failing stage:

    format, alg, kid, signature, state, iss, aud, azp, nonce,
    exp, iat, auth_time, c_hash, at_hash

Each failure is reported by the name of the stage that rejected it.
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
    """Decode one base64url segment without padding."""
    if not isinstance(segment, str) or not segment:
        raise ValueError("segment must be a non-empty string")
    if not all(
        char.isascii() and (char.isalnum() or char in "-_") for char in segment
    ):
        raise ValueError("segment is not base64url")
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
    except (ValueError, UnicodeDecodeError) as exc:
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
    # Sign the segments exactly as transmitted; only decoding may fail here.
    try:
        signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("compact token is not ascii") from exc
    header = _load_json_object(_b64url_decode(parts[0]), "header")
    claims = _load_json_object(_b64url_decode(parts[1]), "payload")
    return {
        "header": header,
        "claims": claims,
        "signing_input": signing_input,
        "signature": parts[2],
    }


def hash_claim(value):
    """Return the OIDC left-half SHA-256 hash claim for a value."""
    if not isinstance(value, str) or not value:
        raise ValueError("hash claim input must be a non-empty string")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("hash claim input must be ascii") from exc
    digest = hashlib.sha256(raw).digest()
    return base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode("ascii")


def _fail(reason):
    return {"ok": False, "reason": reason, "claims": None}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _audiences(claims):
    """Return the audiences as a list, or None if the claim is malformed."""
    aud = claims.get("aud")
    if isinstance(aud, str):
        return [aud] if aud else None
    if isinstance(aud, list):
        if not aud or not all(isinstance(item, str) and item for item in aud):
            return None
        return list(aud)
    return None


def _hash_matches(claims, claim_name, value):
    """Check one of the left-half hash claims; missing or wrong both fail."""
    expected = hash_claim(value)
    actual = claims.get(claim_name)
    return isinstance(actual, str) and hmac.compare_digest(actual, expected)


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
    if now is _MISSING or not _is_int(now):
        raise ValueError("policy must carry an integer now")
    leeway = policy.get("leeway", 0)
    if not _is_int(leeway) or leeway < 0:
        raise ValueError("leeway must be a non-negative integer")
    algorithms = tuple(policy.get("algorithms", ("HS256",)))
    keys = policy.get("keys")
    if not isinstance(keys, Mapping):
        raise ValueError("policy must carry a key mapping")
    max_age = policy.get("max_age")
    if max_age is not None and (not _is_int(max_age) or max_age < 0):
        raise ValueError("max_age must be a non-negative integer")

    # --- format -------------------------------------------------------
    try:
        token = parse_compact_token(response.get("id_token"))
    except (ValueError, TypeError):
        return _fail("malformed")
    header = token["header"]
    claims = token["claims"]

    # --- alg ----------------------------------------------------------
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in algorithms:
        return _fail("alg")

    # --- kid ----------------------------------------------------------
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in keys:
        return _fail("kid")
    secret = keys[kid]
    if not isinstance(secret, str) or not secret:
        return _fail("kid")

    # --- signature (full-length, constant time) -----------------------
    expected = hmac.new(
        secret.encode("utf-8"), token["signing_input"], hashlib.sha256
    ).hexdigest()
    signature = token["signature"]
    if len(signature) != len(expected) or not hmac.compare_digest(expected, signature):
        return _fail("signature")

    # --- state --------------------------------------------------------
    if response.get("state") != state:
        return _fail("state")

    # --- iss ----------------------------------------------------------
    token_issuer = claims.get("iss")
    if not isinstance(token_issuer, str) or token_issuer != issuer:
        return _fail("iss")

    # --- aud ----------------------------------------------------------
    audiences = _audiences(claims)
    if audiences is None or client_id not in audiences:
        return _fail("aud")

    # --- azp ----------------------------------------------------------
    azp = claims.get("azp")
    if len(audiences) > 1:
        if not isinstance(azp, str) or azp != client_id:
            return _fail("azp")
    elif azp is not None:
        if not isinstance(azp, str) or azp != client_id:
            return _fail("azp")

    # --- nonce --------------------------------------------------------
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or token_nonce != nonce:
        return _fail("nonce")

    # --- exp ----------------------------------------------------------
    expiry = claims.get("exp")
    if not _is_int(expiry) or expiry <= now:
        return _fail("exp")

    # --- iat ----------------------------------------------------------
    issued = claims.get("iat")
    if not _is_int(issued) or issued > now + leeway:
        return _fail("iat")

    # --- auth_time ----------------------------------------------------
    if max_age is not None:
        authenticated = claims.get("auth_time")
        if (
            not _is_int(authenticated)
            or authenticated > now
            or now - authenticated > max_age
        ):
            return _fail("auth_time")

    # --- c_hash -------------------------------------------------------
    if not _hash_matches(claims, "c_hash", code):
        return _fail("c_hash")

    # --- at_hash ------------------------------------------------------
    access_token = response.get("access_token")
    if access_token is not None:
        if not isinstance(access_token, str) or not access_token:
            return _fail("malformed")
        if not _hash_matches(claims, "at_hash", access_token):
            return _fail("at_hash")

    return {"ok": True, "reason": None, "claims": dict(claims)}
