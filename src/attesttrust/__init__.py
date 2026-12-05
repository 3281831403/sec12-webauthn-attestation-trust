"""Public interface for the sec12-webauthn-attestation-trust exercise."""

from .trust import (
    ALGORITHMS,
    FORMATS,
    STAGES,
    aaguid_allowed,
    check_client,
    client_hash,
    decode_auth_data,
    decode_flags,
    parse_attestation,
    verify_anchor,
    verify_attestation,
    verify_statement,
)

__all__ = [
    "ALGORITHMS",
    "FORMATS",
    "STAGES",
    "aaguid_allowed",
    "check_client",
    "client_hash",
    "decode_auth_data",
    "decode_flags",
    "parse_attestation",
    "verify_anchor",
    "verify_attestation",
    "verify_statement",
]