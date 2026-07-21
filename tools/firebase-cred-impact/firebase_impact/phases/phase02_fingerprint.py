"""Phase 2 — Project Fingerprinting.

Determines which Firebase services are *reachable* for the project by issuing a
single, benign request to each service's public entrypoint and inspecting the
status code / headers. No data is enumerated — the goal is only to learn which
surfaces exist so later phases know what to assess.
"""

from __future__ import annotations

import asyncio

from ..context import PhaseContext
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase02_fingerprint"
PHASE_TITLE = "Project Fingerprinting"


async def run(ctx: PhaseContext) -> PhaseResult:
    """Fingerprint reachable services and collect response headers."""
    logger.info("Phase 2: fingerprinting reachable services")
    cfg = ctx.config
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    # Run the independent service probes concurrently.
    firestore, rtdb, storage, remote_config, hosting = await asyncio.gather(
        _probe_firestore(ctx),
        _probe_rtdb(ctx),
        _probe_storage(ctx),
        _probe_remote_config(ctx),
        _probe_hosting(ctx),
    )

    services = {
        "authentication": "referenced (validated in Phase 3)",
        "firestore": firestore,
        "realtime_database": rtdb,
        "cloud_storage": storage,
        "remote_config": remote_config,
        "hosting": hosting,
        "cloud_functions": "probed in Phase 7",
        "analytics": "referenced" if cfg.measurement_id else "not referenced",
        "app_check": "not directly detectable without an app-check token",
    }
    result.findings["services"] = services
    for key, val in (
        ("firestore", firestore),
        ("realtime_database", rtdb),
        ("cloud_storage", storage),
    ):
        result.states[key] = _state_from_probe(val)

    result.notes.append(
        "Fingerprinting only checks reachability; access is validated in later phases."
    )
    logger.info("Fingerprint complete: %s", {k: v for k, v in services.items()})
    return result


def _state_from_probe(value: str) -> AccessState:
    if "enabled" in value or "reachable" in value:
        return AccessState.ACCESSIBLE
    if "not enabled" in value or "unreachable" in value:
        return AccessState.NOT_ENABLED
    return AccessState.UNKNOWN


async def _probe_firestore(ctx: PhaseContext) -> str:
    """A reachable Firestore project responds to a document lookup (even if denied).

    We probe a specific (nonexistent) document rather than the bare `/documents`
    collection root: the root-list endpoint returns Google's generic 404 HTML
    error page for healthy projects, which would misreport Firestore as "not
    provisioned". A specific-document GET returns a structured API response, so a
    404 only means "not enabled" when the error message says the database itself
    is absent.
    """
    url = (
        f"https://firestore.googleapis.com/v1/projects/{ctx.config.project_id}"
        "/databases/(default)/documents/impact_probe_col/impact_probe_x"
    )
    resp = await ctx.client.get(
        url,
        params={"key": ctx.config.api_key},
        phase=PHASE_NAME,
        description="Firestore reachability probe (single-document GET)",
    )
    if resp.status_code in (200, 401, 403):
        return "enabled/reachable"
    if resp.status_code == 404:
        body = resp.json()
        message = (
            str((body.get("error") or {}).get("message", ""))
            if isinstance(body, dict)
            else ""
        )
        message = (message or resp.text()).lower()
        if "database" in message and (
            "does not exist" in message or "has not been" in message
        ):
            return "not enabled (Firestore database not provisioned)"
        # Document simply absent — the database is reachable and rules permitted the read.
        return "enabled/reachable"
    return f"unknown (status={resp.status_code})"


async def _probe_rtdb(ctx: PhaseContext) -> str:
    """Realtime Database reachability via a shallow root read."""
    if not ctx.config.database_url:
        return "not referenced (no databaseURL supplied)"
    url = ctx.config.database_url.rstrip("/") + "/.json"
    resp = await ctx.client.get(
        url,
        params={"shallow": "true"},
        phase=PHASE_NAME,
        description="Realtime Database reachability probe (shallow)",
    )
    if resp.status_code in (200, 401, 403):
        return "enabled/reachable"
    if resp.status_code == 404:
        return "not enabled (database not found)"
    return f"unknown (status={resp.status_code})"


async def _probe_storage(ctx: PhaseContext) -> str:
    """Cloud Storage reachability via the Firebase storage metadata endpoint."""
    bucket = ctx.config.storage_bucket
    if not bucket:
        return "not referenced (no storageBucket supplied)"
    url = f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o"
    resp = await ctx.client.get(
        url,
        params={"maxResults": 1},
        phase=PHASE_NAME,
        description="Cloud Storage reachability probe",
    )
    if resp.status_code in (200, 401, 403):
        return "enabled/reachable"
    if resp.status_code == 404:
        return "bucket not found (may use .firebasestorage.app naming)"
    return f"unknown (status={resp.status_code})"


async def _probe_remote_config(ctx: PhaseContext) -> str:
    """Remote Config is reachable if the fetch endpoint acknowledges the project."""
    url = (
        f"https://firebaseremoteconfig.googleapis.com/v1/projects/"
        f"{ctx.config.project_id}/namespaces/firebase:fetch"
    )
    resp = await ctx.client.post(
        url,
        params={"key": ctx.config.api_key},
        json={"app_instance_id": "impact-assessment-probe"},
        phase=PHASE_NAME,
        description="Remote Config reachability probe",
    )
    if resp.status_code in (200, 400):
        return "reachable"
    if resp.status_code == 403:
        return "reachable (access restricted)"
    return f"unknown (status={resp.status_code})"


async def _probe_hosting(ctx: PhaseContext) -> str:
    """Firebase Hosting typically serves the default <project>.web.app domain."""
    url = f"https://{ctx.config.project_id}.web.app/"
    resp = await ctx.client.head(
        url,
        phase=PHASE_NAME,
        description="Firebase Hosting reachability probe",
    )
    if resp.status_code and resp.status_code < 500:
        return f"reachable (status={resp.status_code})"
    return "unreachable / not configured"
