"""Phase 3 — Permission Enumeration (service reachability).

Probes each Supabase sub-service with a single, harmless, read-only request to
determine whether it is reachable and whether the credential is accepted. No
data is created, modified, or deleted in this phase.
"""

from __future__ import annotations

from .classify import classify_response
from .http_client import SupabaseHTTPClient
from .models import AccessResult, Assessment, ProbeRecord

# (label, method, path) for each service's cheapest safe probe.
_SERVICE_PROBES: list[tuple[str, str, str]] = [
    ("REST API (PostgREST root)", "GET", "rest/v1/"),
    ("Storage API (list buckets)", "GET", "storage/v1/bucket"),
    ("Edge Functions gateway", "GET", "functions/v1/"),
    ("Auth settings (GoTrue)", "GET", "auth/v1/settings"),
    ("Auth health", "GET", "auth/v1/health"),
    ("Realtime endpoint", "GET", "realtime/v1/"),
]


async def enumerate_services(
    client: SupabaseHTTPClient, assessment: Assessment
) -> list[ProbeRecord]:
    """Probe every top-level Supabase service and record the outcome.

    Returns:
        The list of :class:`ProbeRecord` objects created in this phase.
    """
    records: list[ProbeRecord] = []
    for label, method, path in _SERVICE_PROBES:
        probe = ProbeRecord(
            phase="permissions",
            label=label,
            method=method,
            url=client.url(path),
            result=AccessResult.ERROR,
        )
        try:
            response = await client.request(method, path)
            result, detail = classify_response(response)
            probe.status_code = response.status_code
            probe.result = result
            probe.detail = detail
            if response.status_code >= 400:
                # Keep a short slice of the error body for context only.
                probe.error = response.text[:280] or None
        except Exception as exc:  # noqa: BLE001
            probe.error = str(exc)
            probe.detail = "network error"
        assessment.add_probe(probe)
        records.append(probe)
    return records
