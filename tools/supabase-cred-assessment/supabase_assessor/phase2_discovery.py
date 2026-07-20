"""Phase 2 — Project Discovery.

Fingerprints the project by probing the PostgREST root endpoint. This is a
read-only ``GET`` and reveals the project reference, API version, server
software, and (where the CDN exposes it) the serving region.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .http_client import SupabaseHTTPClient
from .models import (
    AccessResult,
    Assessment,
    ProbeRecord,
    ProjectInfo,
)

# Supabase project URLs look like https://<ref>.supabase.co
_REF_RE = re.compile(r"^https?://([a-z0-9]{16,40})\.supabase\.(co|in|net)", re.I)


def _extract_ref(url: str) -> str | None:
    """Extract the project reference from a canonical Supabase URL."""
    match = _REF_RE.match(url)
    if match:
        return match.group(1)
    # Self-hosted or custom-domain projects have no derivable ref.
    return None


async def discover_project(
    client: SupabaseHTTPClient, assessment: Assessment
) -> ProjectInfo:
    """Fingerprint the target project via its REST root.

    Args:
        client: Shared HTTP client.
        assessment: The assessment accumulator (probes are appended to it).

    Returns:
        A populated :class:`ProjectInfo`.
    """
    info = ProjectInfo(supabase_url=assessment.supabase_url)
    info.project_ref = _extract_ref(assessment.supabase_url) or assessment.jwt.project_ref

    # The REST root returns the OpenAPI document and useful response headers.
    probe = ProbeRecord(
        phase="discovery",
        label="REST API root reachability",
        method="GET",
        url=client.url("rest/v1/"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request("GET", "rest/v1/")
        probe.status_code = response.status_code
        info.reachable = response.status_code < 500
        info.server_headers = response.headers

        # Common Supabase/CDN headers that carry useful metadata.
        info.rest_api_version = (
            response.headers.get("x-postgrest-version")
            or _from_server_header(response.headers.get("server"))
        )
        info.region = _extract_region(response.headers)
        info.server_metadata = {
            "server": response.headers.get("server"),
            "cf_ray": response.headers.get("cf-ray"),
            "content_profile": response.headers.get("content-profile"),
            "content_type": response.headers.get("content-type"),
            "x_kong_upstream_latency": response.headers.get("x-kong-upstream-latency"),
        }
        probe.result = (
            AccessResult.SUCCESS if info.reachable else AccessResult.ERROR
        )
        probe.detail = f"reachable={info.reachable}"
    except Exception as exc:  # noqa: BLE001 - we record, never crash a phase.
        probe.error = str(exc)
        probe.detail = "network error contacting REST root"
    assessment.add_probe(probe)

    return info


def _from_server_header(server: str | None) -> str | None:
    """Pull a version-looking token out of the ``Server`` header if present."""
    if not server:
        return None
    match = re.search(r"([\d.]+)", server)
    return match.group(1) if match else None


def _extract_region(headers: dict[str, str]) -> str | None:
    """Best-effort region extraction from CDN headers.

    Cloudflare's ``cf-ray`` ends with a colo code (e.g. ``...-SIN``) and some
    deployments expose ``fly-region`` / ``x-served-by``. None of this is
    authoritative, so callers should treat it as a hint.
    """
    cf_ray = headers.get("cf-ray")
    if cf_ray and "-" in cf_ray:
        return cf_ray.rsplit("-", 1)[-1]
    return headers.get("fly-region") or headers.get("x-served-by")
