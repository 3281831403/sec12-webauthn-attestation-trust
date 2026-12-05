"""Public smoke tests for WebAuthn attestation trust."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from attesttrust import (
    STAGES,
    aaguid_allowed,
    check_client,
    client_hash,
    decode_auth_data,
    decode_flags,
    parse_attestation,
    verify_anchor,
    verify_statement,
    verify_attestation,
)

KEY = "attest-secret"
NOW = "2026-06-01T00:00:00Z"
RP_HASH = b"\x11" * 32
AAGUID = bytes.fromhex("00112233445566778899aabbccddeeff")
CRED = b"credential-0123456789"
LEAF = b"leaf-certificate-der-0123456789abcdef"
ROOT = b"root-certificate-der-0123456789abcdef"
PINNED = (hashlib.sha256(ROOT).hexdigest(),)
CHALLENGE = base64.urlsafe_b64encode(b"c" * 32).decode("ascii").rstrip("=")
CLIENT_RAW = (
    '{"type":"webauthn.create","challenge":"%s","origin":"https://rp.example.org"}' % CHALLENGE
).encode("ascii")
CLIENT = json.loads(CLIENT_RAW)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def auth_data(flags=69, count=5, aaguid=AAGUID, cred=CRED):
    return (
        RP_HASH
        + bytes([flags])
        + count.to_bytes(4, "big")
        + aaguid
        + len(cred).to_bytes(2, "big")
        + cred
    )


def attestation(fmt="packed", alg=-7, raw=None, chain=(LEAF, ROOT), client=CLIENT_RAW,
                key=KEY, aaguid=AAGUID):
    raw = auth_data(aaguid=aaguid) if raw is None else raw
    signature = hmac.new(
        key.encode(), raw + hashlib.sha256(client).digest(), hashlib.sha256
    ).digest()
    body = {
        "fmt": fmt,
        "authenticator_data": _b64(raw),
        "client_data": _b64(client),
    }
    if fmt != "none":
        body["alg"] = alg
        body["sig"] = _b64(signature)
        body["x5c"] = [_b64(item) for item in chain]
    return json.dumps(body)


def test_attestation_envelope_and_format_rules() -> None:
    parsed = parse_attestation(attestation())
    assert parsed["fmt"] == "packed"
    assert parsed["alg"] == -7
    assert len(parsed["x5c"]) == 2
    unattested = parse_attestation(attestation(fmt="none"))
    assert unattested["fmt"] == "none"
    for broken in (
        attestation(fmt="none")[:-1] + ',"x5c":["%s"]}' % _b64(ROOT),
        attestation(alg=-8),
        attestation(alg="ES256"),
        attestation(chain=()),
        attestation(chain=(LEAF, ROOT, LEAF, ROOT)),
        '{"fmt":"packed"}',
        attestation()[:-1] + ',"realm":"x"}',
        attestation(fmt="tpm", alg=-7).replace('"tpm"', '"android"'),
    ):
        with pytest.raises(ValueError):
            parse_attestation(broken)


def test_auth_data_layout() -> None:
    decoded = decode_auth_data(auth_data())
    assert decoded["aaguid"] == "00112233-4455-6677-8899-aabbccddeeff"
    assert decoded["sign_count"] == 5
    assert decoded["credential_id"] == _b64(CRED)
    assert decoded["flags"] == {"up": True, "uv": True, "at": True, "ed": False}
    assert decode_flags(69)["at"] is True
    for broken in (
        auth_data()[:54],
        auth_data(cred=b"short"),
        auth_data(cred=b""),
        auth_data() + b"tail",
        auth_data()[:32],
    ):
        with pytest.raises(ValueError):
            decode_auth_data(broken)


def test_client_data_is_checked_and_hashed_raw() -> None:
    assert check_client(CLIENT)["state"] == "ok"
    assert client_hash(CLIENT_RAW) == hashlib.sha256(CLIENT_RAW).hexdigest()
    assert check_client(dict(CLIENT, type="webauthn.get"))["reason"] == "wrong_ceremony"
    assert check_client(dict(CLIENT, origin="http://rp.example.org"))["reason"] == "wrong_origin"
    assert check_client(dict(CLIENT, origin="https://rp.example.org/path"))["reason"] == (
        "wrong_origin"
    )
    assert check_client(dict(CLIENT, challenge=_b64(b"c" * 31)))["reason"] == (
        "malformed_challenge"
    )
    assert check_client({"type": "webauthn.create"})["reason"] == "malformed_client"


def test_statement_and_anchor() -> None:
    parsed = parse_attestation(attestation())
    assert verify_statement(parsed, KEY)["state"] == "ok"
    assert verify_statement(parsed, "other-secret")["reason"] == "statement_mismatch"
    tampered = dict(parsed)
    tampered["sig"] = parsed["sig"][:-1] + bytes([parsed["sig"][-1] ^ 1])
    assert verify_statement(tampered, KEY)["reason"] == "statement_mismatch"
    assert verify_anchor(parsed, PINNED)["state"] == "ok"
    assert verify_anchor(parsed, (hashlib.sha256(LEAF).hexdigest(),))["reason"] == (
        "untrusted_anchor"
    )
    assert verify_anchor(parse_attestation(attestation(chain=(LEAF,))), PINNED)[
        "reason"
    ] == "untrusted_anchor"
    assert aaguid_allowed(parsed["fmt"], ("*",)) is True


def test_pipeline_registers_and_rolls_back() -> None:
    accepted = verify_attestation(attestation(), KEY, PINNED, ("*",), NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "register"
    assert accepted["stages"] == list(STAGES)
    assert accepted["credential_id"] == _b64(CRED)
    assert accepted["record"]["aaguid"] == "00112233-4455-6677-8899-aabbccddeeff"
    assert accepted["record"]["sign_count"] == 5
    assert verify_attestation(attestation(), KEY, PINNED, ("*",), NOW) == accepted
    blocked = verify_attestation(attestation(aaguid=bytes(16)), KEY, PINNED, (), NOW)
    assert blocked["stage"] == "policy"
    assert blocked["reason"] == "aaguid_blocked"
    assert blocked["stages"] == ["parse", "client", "statement", "anchor", "policy"]
    assert blocked["credential_id"] == ""
    assert blocked["record"] == {}
    no_flags = verify_attestation(attestation(raw=auth_data(flags=5)), KEY, PINNED, ("*",), NOW)
    assert no_flags["reason"] == "flag_required"