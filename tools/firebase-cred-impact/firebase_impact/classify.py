"""Shared interpretation of Google responses: status codes and error bodies.

Keeping this in one place (mirroring the Supabase tool's ``classify`` module)
guarantees every phase reads the same response the same way, so the privilege
matrix stays consistent. Each phase previously carried its own drifting copy.
"""

from __future__ import annotations

from .models import AccessState

# Why a 404 is the evidence for a public read (see ``missing_is_accessible``).
READABLE_404 = (
    "A 404 here means the rules allowed the read and only the probe object is "
    "missing. A denied read returns 403."
)


def classify(status: int | None, *, missing_is_accessible: bool = False) -> AccessState:
    """Map an HTTP status code to a normalised access verdict.

    Args:
        status: The HTTP status code, or ``None`` for a transport failure.
        missing_is_accessible: Set for read probes that deliberately target a
            nonexistent resource *after* the service/bucket is known to exist.
            There a 404 means the resource was reachable and the rules permitted
            the read (only the probed object is absent), so it maps to
            ``ACCESSIBLE``. A genuine denial surfaces as 403. Leave ``False`` for
            presence/listing probes, where a 404 keeps its literal "not found"
            meaning.
    """
    if status is None:
        return AccessState.ERROR
    if status in (200, 204):
        return AccessState.ACCESSIBLE
    if status == 401:
        return AccessState.AUTH_REQUIRED
    if status == 403:
        return AccessState.DENIED
    if status == 404:
        return (
            AccessState.ACCESSIBLE if missing_is_accessible else AccessState.NOT_FOUND
        )
    return AccessState.UNKNOWN


def error_code(payload: object) -> str | None:
    """Return the machine-readable code from a Google API error body, if any.

    API-key errors carry it in ``details[].reason``; their ``message`` is prose
    ("API key not valid. Please pass a valid API key."). Identity Toolkit puts the
    code first in ``message`` ("WEAK_PASSWORD : Password should be at least ...").
    """
    error = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(error, dict):
        return None
    for detail in error.get("details") or []:
        if isinstance(detail, dict) and detail.get("reason"):
            return str(detail["reason"])
    message = str(error.get("message") or "")
    if message.startswith(("API key not valid", "API key expired")):
        return "API_KEY_INVALID"
    return message.split(" : ")[0] or error.get("status")
