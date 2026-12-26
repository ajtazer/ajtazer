"""Shared logic to normalise an HTTP response into an :class:`AccessResult`.

Keeping this in one place guarantees every phase interprets Supabase's status
codes identically, which is what makes the privilege matrix trustworthy.
"""

from __future__ import annotations

from .http_client import Response
from .models import AccessResult


def classify_response(response: Response) -> tuple[AccessResult, str]:
    """Map an HTTP response to a normalised result and a short detail string.

    The mapping reflects how Supabase's PostgREST / GoTrue / Storage services
    signal outcomes:

    * ``2xx``           -> success (the credential could perform the action)
    * ``401``           -> the credential itself was rejected
    * ``403``           -> reached the resource but RLS / role denied it
    * ``404``           -> resource or endpoint does not exist
    * ``429``           -> rate-limited after retries; outcome indeterminate
    * ``4xx`` (other)   -> treated as denied/blocked, detail preserved
    * ``5xx``           -> server error (recorded as error)
    """
    code = response.status_code
    if 200 <= code < 300:
        return AccessResult.SUCCESS, f"HTTP {code}"
    if code == 401:
        return AccessResult.UNAUTHORIZED, "HTTP 401 credential rejected"
    if code == 403:
        return AccessResult.PERMISSION_DENIED, "HTTP 403 permission denied"
    if code == 404:
        return AccessResult.NOT_FOUND, "HTTP 404 not found"
    if code == 406:
        # PostgREST returns 406 when the resource exists but the Accept/profile
        # negotiation fails — the resource is still "reachable".
        return AccessResult.SUCCESS, "HTTP 406 resource present (negotiation)"
    if code == 429:
        # Rate-limited even after the client's retries — a throttled response
        # tells us nothing about whether the credential is permitted.
        return AccessResult.UNKNOWN, "HTTP 429 rate-limited (indeterminate)"
    if 400 <= code < 500:
        return AccessResult.PERMISSION_DENIED, f"HTTP {code} blocked"
    return AccessResult.ERROR, f"HTTP {code} server error"
