"""Phase 1 — Credential Identification.

Supabase legacy keys (``anon`` / ``service_role``) are unsigned-from-our-side
JWTs: we can decode the header and payload without the signing secret because
JWTs are only base64url-encoded, not encrypted. The newer publishable/secret
keys (``sb_publishable_...`` / ``sb_secret_...``) are opaque, so we classify
those separately.

This phase performs **no** network I/O — it is pure, local, and safe.
"""

from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.json import JSON
from rich.panel import Panel

from .models import JWTAnalysis


def _b64url_decode(segment: str) -> bytes:
    """Decode a base64url JWT segment, restoring any stripped ``=`` padding."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _classify_key(key: str, payload: dict[str, Any]) -> str:
    """Classify the credential kind from its prefix or JWT ``role`` claim."""
    if key.startswith("sb_publishable_"):
        return "publishable"
    if key.startswith("sb_secret_"):
        return "secret"
    role = payload.get("role")
    if role == "service_role":
        return "service_role"
    if role == "anon":
        return "anon"
    if role:
        return f"jwt:{role}"
    return "unknown"


def analyze_key(key: str) -> JWTAnalysis:
    """Decode and inspect a Supabase key without contacting the network.

    Args:
        key: The raw Supabase API key (JWT or ``sb_*`` opaque key).

    Returns:
        A populated :class:`JWTAnalysis`.
    """
    analysis = JWTAnalysis()

    # Opaque non-JWT keys (new-style Supabase keys) cannot be decoded locally.
    if key.startswith(("sb_publishable_", "sb_secret_")):
        analysis.is_jwt = False
        analysis.key_kind = _classify_key(key, {})
        analysis.notes.append(
            "New-style opaque Supabase key; claims are not locally decodable. "
            "Role/expiry are managed server-side and must be confirmed via the "
            "project dashboard."
        )
        return analysis

    parts = key.split(".")
    if len(parts) != 3:
        analysis.notes.append(
            "Key is not a three-segment JWT and not a recognised opaque key."
        )
        return analysis

    analysis.is_jwt = True
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (binascii.Error, ValueError, json.JSONDecodeError) as exc:
        analysis.notes.append(f"Failed to decode JWT segments: {exc}")
        return analysis

    analysis.valid_structure = True
    analysis.header = header
    analysis.payload = payload

    # Extract the well-known Supabase/JWT claims.
    analysis.role = payload.get("role")
    analysis.issuer = payload.get("iss")
    # ``aud`` may be a string or a list per the JWT spec.
    aud = payload.get("aud")
    analysis.audience = ", ".join(aud) if isinstance(aud, list) else aud
    analysis.subject = payload.get("sub")
    analysis.project_ref = payload.get("ref")
    analysis.key_kind = _classify_key(key, payload)

    # Convert epoch timestamps into human-readable ISO-8601 UTC strings.
    if isinstance(payload.get("iat"), (int, float)):
        analysis.issued_at = datetime.fromtimestamp(
            payload["iat"], tz=timezone.utc
        ).isoformat()
    if isinstance(payload.get("exp"), (int, float)):
        exp_dt = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
        analysis.expires_at = exp_dt.isoformat()
        analysis.is_expired = exp_dt < datetime.now(tz=timezone.utc)

    # Anything not part of the standard claim set is a custom claim worth noting.
    standard = {"role", "iss", "aud", "sub", "ref", "iat", "exp", "nbf", "jti"}
    analysis.custom_claims = {
        k: v for k, v in payload.items() if k not in standard
    }

    if analysis.key_kind == "service_role":
        analysis.notes.append(
            "service_role key bypasses Row Level Security — treat as a full "
            "database admin credential."
        )
    if analysis.is_expired:
        analysis.notes.append("Key is EXPIRED; live access checks may all fail.")

    return analysis


def render_jwt(console: Console, analysis: JWTAnalysis) -> None:
    """Pretty-print the decoded JWT header and payload to the console."""
    if not analysis.is_jwt:
        console.print(
            Panel(
                "\n".join(analysis.notes) or "Opaque / non-JWT key.",
                title="[bold]Phase 1 — Credential Identification[/bold]",
                border_style="yellow",
            )
        )
        return

    header_json = JSON(json.dumps(analysis.header, indent=2))
    payload_json = JSON(json.dumps(analysis.payload, indent=2))
    console.print(
        Panel(header_json, title="JWT Header", border_style="cyan", expand=False)
    )
    console.print(
        Panel(payload_json, title="JWT Payload", border_style="cyan", expand=False)
    )
