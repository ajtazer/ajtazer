"""Shared HTTP-status → access-verdict classifier for every Firebase phase.

Keeping this in one place (mirroring the Supabase tool's ``classify`` module)
guarantees Firestore, Realtime Database and Storage interpret status codes
identically, so the privilege matrix stays consistent. Each phase previously
carried its own drifting copy of this logic.
"""

from __future__ import annotations

from .models import AccessState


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
