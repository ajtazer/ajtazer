"""Phase 1 — Credential Identification.

Validates the API key and records all configuration metadata. API-key validity
is established by calling the Identity Toolkit ``getProjectConfig`` endpoint,
which returns ``API_KEY_INVALID`` for a dead key and a normal payload (or a
different, non-key error) for a live one. This is a read-only lookup.
"""

from __future__ import annotations

from ..context import PhaseContext
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase01_identify"
PHASE_TITLE = "Credential Identification"

# Identity Toolkit endpoint used purely to test key liveness (no mutation).
_GET_PROJECT_CONFIG = "https://identitytoolkit.googleapis.com/v1/projects"


async def run(ctx: PhaseContext) -> PhaseResult:
    """Identify the credential and confirm whether the API key is live."""
    logger.info("Phase 1: identifying credential and validating API key")
    cfg = ctx.config
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    # Record all provided/derived metadata (secrets masked in the sanitized view).
    result.findings["metadata"] = cfg.sanitized()

    # -- API key validity -------------------------------------------------- #
    resp = await ctx.client.get(
        _GET_PROJECT_CONFIG,
        params={"key": cfg.api_key},
        phase=PHASE_NAME,
        description="Identity Toolkit getProjectConfig — API key liveness check",
    )

    key_state = AccessState.UNKNOWN
    key_valid: bool | None = None
    payload = resp.json() or {}
    error_status = _extract_error_status(payload)

    if error_status == "API_KEY_INVALID":
        key_valid = False
        key_state = AccessState.DENIED
        result.notes.append("API key is INVALID / revoked (API_KEY_INVALID).")
    elif resp.status_code == 200:
        key_valid = True
        key_state = AccessState.ACCESSIBLE
        result.notes.append("API key is LIVE and accepted by Identity Toolkit.")
    elif error_status in {"PERMISSION_DENIED", "MISSING_OR_INVALID_API_KEY"}:
        key_valid = False
        key_state = AccessState.AUTH_REQUIRED
        result.notes.append(f"Identity Toolkit rejected the key ({error_status}).")
    elif resp.status_code in (400, 401, 403):
        # A 4xx that is NOT an invalid-key error still means the key is a real,
        # recognized key (the request reached project-scoped authorization).
        key_valid = True
        key_state = AccessState.ACCESSIBLE
        result.notes.append(
            f"API key appears LIVE (endpoint returned {resp.status_code} / {error_status or 'no error code'})."
        )
    else:
        result.notes.append(
            f"Could not conclusively validate the API key (status={resp.status_code})."
        )

    # -- Discover region hints, if the config response exposes any --------- #
    region = _discover_region(cfg, payload)

    result.findings.update(
        {
            "api_key_valid": key_valid,
            "api_key_masked": cfg.sanitized()["api_key"],
            "referenced_services": _referenced_services(cfg),
            "region_hint": region,
        }
    )
    result.states["api_key"] = key_state

    logger.info("API key valid=%s | region_hint=%s", key_valid, region)
    return result


def _extract_error_status(payload: dict) -> str | None:
    """Pull the Google API error ``status``/``message`` code from a payload."""
    error = payload.get("error")
    if isinstance(error, dict):
        # e.g. {"error": {"message": "API_KEY_INVALID", "status": "INVALID_ARGUMENT"}}
        return error.get("message") or error.get("status")
    return None


def _discover_region(cfg, payload: dict) -> str | None:
    """Best-effort region inference from the database URL or config payload."""
    if cfg.database_url and ".firebasedatabase.app" in cfg.database_url:
        # Regional RTDB URLs look like https://<db>.<region>.firebasedatabase.app
        host = cfg.database_url.split("//", 1)[-1]
        parts = host.split(".")
        if len(parts) >= 3 and parts[-2] == "firebasedatabase":
            return parts[1]
    # getProjectConfig does not normally reveal region without auth.
    return None


def _referenced_services(cfg) -> list[str]:
    """List Firebase services *referenced* by the supplied configuration."""
    services: list[str] = ["Authentication (Identity Toolkit)"]
    if cfg.database_url:
        services.append("Realtime Database")
    if cfg.storage_bucket:
        services.append("Cloud Storage")
    if cfg.measurement_id:
        services.append("Analytics (metadata only)")
    # Firestore & Functions are project-wide and always worth probing.
    services.extend(["Firestore", "Cloud Functions", "Remote Config"])
    return sorted(set(services))
