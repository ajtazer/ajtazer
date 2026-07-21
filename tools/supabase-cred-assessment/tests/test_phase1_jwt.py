"""Offline unit tests for Phase 1 (JWT decoding) — no network required."""

from __future__ import annotations

import base64
import json

from supabase_assessor.phase1_jwt import analyze_key


def _make_jwt(header: dict, payload: dict) -> str:
    """Build an unsigned test JWT (base64url header.payload.signature)."""

    def enc(obj: dict) -> str:
        raw = json.dumps(obj).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{enc(header)}.{enc(payload)}.{enc({'sig': 'fake'})}"


def test_decodes_anon_key_claims() -> None:
    token = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {
            "role": "anon",
            "iss": "supabase",
            "ref": "abcdefghijklmnop",
            "aud": "authenticated",
            "iat": 1_600_000_000,
            "exp": 9_999_999_999,
            "custom": "value",
        },
    )
    result = analyze_key(token)
    assert result.is_jwt and result.valid_structure
    assert result.role == "anon"
    assert result.key_kind == "anon"
    assert result.issuer == "supabase"
    assert result.project_ref == "abcdefghijklmnop"
    assert result.is_expired is False
    assert result.custom_claims == {"custom": "value"}


def test_flags_service_role_and_expiry() -> None:
    token = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"role": "service_role", "iss": "supabase", "exp": 1_000_000_000},
    )
    result = analyze_key(token)
    assert result.key_kind == "service_role"
    assert result.is_expired is True
    assert any("bypasses Row Level Security" in n for n in result.notes)


def test_classifies_opaque_new_style_key() -> None:
    result = analyze_key("sb_secret_abcd1234")
    assert result.is_jwt is False
    assert result.key_kind == "secret"


def test_rejects_non_jwt_garbage() -> None:
    result = analyze_key("not-a-real-key")
    assert result.is_jwt is False
    assert result.valid_structure is False
