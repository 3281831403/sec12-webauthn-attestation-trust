"""WebAuthn attestation verification against pinned trust anchors.

An attestation object carries a format, an algorithm, a signature, a
certificate chain, the raw authenticator data and the raw client data.  The
authenticator data is a fixed layout: thirty two bytes of relying party hash,
one flag byte, a four byte counter, sixteen bytes of authenticator identifier,
a two byte credential identifier length and the credential identifier itself.
The client data must name the create ceremony, carry a thirty two byte challenge
and an https origin without path or query.  The signature is HMAC-SHA256 over
the raw authenticator data and the digest of the raw client data; the chain is
at most three certificates and its last certificate must be pinned.  The format
none must not carry a statement, packed accepts only the two listed algorithms,
the user presence and attested credential bits must stand and the authenticator
identifier must be allowed.  The walk is parse, client, statement, anchor,
policy and register; a refusal keeps the stages already walked and hands back no
credential.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re

ERROR = "invalid attestation"
STAGES = ("parse", "client", "statement", "anchor", "policy", "register")
FORMATS = ("packed", "none", "tpm")
ALGORITHMS = (-7, -257)
ORIGIN_PATTERN = re.compile(r"https://[a-z0-9.-]{3,253}")
FLAG_UP = 1
FLAG_UV = 4
FLAG_AT = 64
FLAG_ED = 128
B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _text(value, limit):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    try:
        text = value.encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _unb64(text):
    if not text or "=" in text or len(text) % 4 == 1:
        raise ValueError(ERROR)
    if any(char not in B64U for char in text):
        raise ValueError(ERROR)
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != text:
        raise ValueError(ERROR)
    return raw


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _pairs(pairs):
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise ValueError(ERROR)
        seen.add(name)
    return dict(pairs)


def parse_attestation(text):
    """Read one attestation object."""
    body = _text(text, 12000)
    try:
        value = json.loads(body, object_pairs_hook=_pairs)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    allowed = {"fmt", "alg", "sig", "x5c", "authenticator_data", "client_data"}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError(ERROR)
    for field in ("fmt", "authenticator_data", "client_data"):
        if field not in value:
            raise ValueError(ERROR)
    fmt = value["fmt"]
    if fmt not in FORMATS:
        raise ValueError(ERROR)
    if fmt == "none":
        if set(value) & {"alg", "sig", "x5c"}:
            raise ValueError(ERROR)
    else:
        for field in ("alg", "sig", "x5c"):
            if field not in value:
                raise ValueError(ERROR)
        if type(value["alg"]) is not int or value["alg"] not in ALGORITHMS:
            raise ValueError(ERROR)
        signature = _unb64(_text(value["sig"], 200))
        if len(signature) != 32:
            raise ValueError(ERROR)
        chain = value["x5c"]
        if not isinstance(chain, list) or not 1 <= len(chain) <= 3:
            raise ValueError(ERROR)
        certs = []
        for item in chain:
            certs.append(_unb64(_text(item, 4000)))
        value["x5c"] = certs
    return {
        "fmt": fmt,
        "alg": value.get("alg"),
        "sig": _unb64(value["sig"]) if fmt != "none" else b"",
        "x5c": value.get("x5c", []),
        "authenticator_data": _unb64(_text(value["authenticator_data"], 4096)),
        "client_data": _unb64(_text(value["client_data"], 4096)),
    }


def decode_auth_data(raw):
    """Split the fixed authenticator data layout."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 55:
        raise ValueError(ERROR)
    flags = decode_flags(raw[32])
    count = int.from_bytes(raw[33:37], "big")
    aaguid = raw[37:53].hex()
    formatted = "%s-%s-%s-%s-%s" % (
        aaguid[0:8], aaguid[8:12], aaguid[12:16], aaguid[16:20], aaguid[20:32]
    )
    length = int.from_bytes(raw[53:55], "big")
    if not 16 <= length <= 1024:
        raise ValueError(ERROR)
    if len(raw) != 55 + length:
        raise ValueError(ERROR)
    return {
        "flags": flags,
        "sign_count": count,
        "aaguid": formatted,
        "credential_id": _b64(bytes(raw[55:])),
    }


def decode_flags(byte):
    if type(byte) is not int or not 0 <= byte <= 255:
        raise ValueError(ERROR)
    return {
        "up": bool(byte & FLAG_UP),
        "uv": bool(byte & FLAG_UV),
        "at": bool(byte & 64),
        "ed": bool(byte & FLAG_ED),
    }


def client_hash(raw):
    """Digest the raw client data exactly as received."""
    return hashlib.sha256(bytes(raw)).hexdigest()


def check_client(client):
    """Validate the collected client data."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(client, dict) or set(client) != {"type", "challenge", "origin"}:
        result["reason"] = "malformed_client"
        return result
    if client["type"] != "webauthn.create":
        result["reason"] = "wrong_ceremony"
        return result
    challenge = None
    try:
        challenge = _unb64(_text(client["challenge"], 200))
    except (TypeError, ValueError):
        result["reason"] = "malformed_challenge"
        return result
    if len(challenge) != 32:
        result["reason"] = "malformed_challenge"
        return result
    try:
        origin = _text(client["origin"], 300)
    except (TypeError, ValueError):
        result["reason"] = "wrong_origin"
        return result
    if not ORIGIN_PATTERN.fullmatch(origin):
        result["reason"] = "wrong_origin"
        return result
    result["state"] = "ok"
    return result


def verify_statement(attestation, key):
    """Check the statement signature over the authenticator and client data."""
    result = {"state": "rejected", "reason": ""}
    if attestation["fmt"] == "none":
        result["state"] = "ok"
        return result
    material = bytes(attestation["authenticator_data"]) + hashlib.sha256(
        bytes(attestation["client_data"])
    ).digest()
    expected = hmac.new(str(key).encode("utf-8"), material, hashlib.sha256).digest()
    if not hmac.compare_digest(bytes(attestation["sig"]), expected):
        result["reason"] = "statement_mismatch"
        return result
    result["state"] = "ok"
    return result


def verify_anchor(attestation, pinned):
    """The last certificate of the chain must be pinned."""
    result = {"state": "rejected", "reason": ""}
    chain = attestation["x5c"]
    if not chain:
        if attestation["fmt"] == "none":
            result["state"] = "ok"
            return result
        result["reason"] = "missing_anchor"
        return result
    fingerprints = [hashlib.sha256(item).hexdigest() for item in chain]
    if fingerprints[-1] not in pinned:
        result["reason"] = "untrusted_anchor"
        return result
    result["state"] = "ok"
    return result


def aaguid_allowed(aaguid, allowlist):
    """Match the authenticator identifier against the allow list."""
    names = tuple(allowlist) if isinstance(allowlist, (list, tuple, set)) else ()
    if "*" in names:
        return True
    return aaguid in names


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["credential_id"] = ""
    result["record"] = {}
    return result


def verify_attestation(text, key, pinned, allowlist, now):
    """Walk parse, client, statement, anchor, policy and register."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "credential_id": "",
        "record": {},
    }
    try:
        attestation = parse_attestation(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_attestation")
    try:
        decoded = decode_auth_data(attestation["authenticator_data"])
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_authenticator_data")
    try:
        raw_client = json.loads(bytes(attestation["client_data"]).decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return _reject(result, "client", "malformed_client")
    client = check_client(raw_client)
    if client["state"] != "ok":
        return _reject(result, "client", client["reason"])
    result["credential_id"] = decoded["credential_id"]
    statement = verify_statement(attestation, key)
    if statement["state"] != "ok":
        return _reject(result, "statement", statement["reason"])
    anchor = verify_anchor(attestation, pinned)
    if anchor["state"] != "ok":
        return _reject(result, "anchor", anchor["reason"])
    if not decoded["flags"]["up"] or not decoded["flags"]["at"]:
        return _reject(result, "policy", "flag_required")
    if decoded["sign_count"] < 1:
        return _reject(result, "policy", "counter_reset")
    if not aaguid_allowed(decoded["aaguid"], allowlist):
        return _reject(result, "policy", "aaguid_blocked")
    record = {
        "credential_id": decoded["credential_id"],
        "aaguid": decoded["aaguid"],
        "fmt": attestation["fmt"],
        "sign_count": decoded["sign_count"],
        "origin": raw_client["origin"],
        "created": str(now),
    }
    result.update(state="accepted", stage="register", stages=list(STAGES),
                  credential_id=decoded["credential_id"], record=record)
    return result