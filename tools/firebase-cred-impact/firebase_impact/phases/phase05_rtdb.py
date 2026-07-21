"""Phase 5 — Realtime Database Assessment.

Determines database availability and whether public (unauthenticated) read/write
is permitted. All probes are minimal:

* Reads use ``?shallow=true`` on the root, which returns only top-level *keys*
  (booleans), never the data itself — so the tool cannot download the database.
* A write is attempted only under ``--active``, targets a disposable path, and is
  removed immediately.
"""

from __future__ import annotations

import secrets

from ..context import PhaseContext
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase05_rtdb"
PHASE_TITLE = "Realtime Database Assessment"


async def run(ctx: PhaseContext) -> PhaseResult:
    """Assess Realtime Database availability and public read/write posture."""
    logger.info("Phase 5: assessing Realtime Database (active=%s)", ctx.active)
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    db_url = ctx.config.database_url
    if not db_url:
        result.states["available"] = AccessState.NOT_ENABLED
        result.findings["available"] = False
        result.notes.append("No databaseURL supplied; Realtime Database not assessed.")
        return result

    base = db_url.rstrip("/")

    # -- Availability + public read (shallow, keys only) ------------------- #
    read = await ctx.client.get(
        f"{base}/.json",
        params={"shallow": "true"},
        phase=PHASE_NAME,
        description="RTDB shallow root read (top-level keys only, no data)",
    )
    if read.status_code == 404:
        result.states["available"] = AccessState.NOT_ENABLED
        result.findings["available"] = False
        result.notes.append("Realtime Database not found at the supplied URL.")
        return result

    result.findings["available"] = True
    result.states["available"] = AccessState.ACCESSIBLE
    read_state = _classify(read.status_code)
    result.states["read"] = read_state
    result.findings["public_read"] = read_state.value
    if read_state is AccessState.ACCESSIBLE:
        result.notes.append("Realtime Database allows UNAUTHENTICATED read (public).")
    else:
        result.notes.append(f"Realtime Database read => {read_state.value}.")

    # -- Public write ------------------------------------------------------ #
    if not ctx.active:
        result.states["write"] = AccessState.SKIPPED
        result.findings["public_write"] = "skipped (requires --active)"
        result.notes.append(
            "Write test skipped — pass --active to probe write access safely."
        )
    else:
        write_state = await _probe_write(ctx, base)
        result.states["write"] = write_state
        result.findings["public_write"] = write_state.value

    return result


async def _probe_write(ctx: PhaseContext, base: str) -> AccessState:
    """Write a single disposable node under a probe path, then delete it."""
    path = f"impact_assessment_probe/{secrets.token_hex(6)}"
    url = f"{base}/{path}.json"
    resp = await ctx.client.request(
        "PUT",
        url,
        json={"_note": "authorized security assessment probe — safe to delete"},
        phase=PHASE_NAME,
        description="ACTIVE RTDB write probe (disposable node)",
    )
    state = _classify(resp.status_code)
    if resp.ok:
        await ctx.client.request(
            "DELETE",
            url,
            phase=PHASE_NAME,
            description="Cleanup: delete disposable RTDB write probe",
        )
        logger.info("RTDB write probe succeeded and was cleaned up.")
    return state


def _classify(status: int | None) -> AccessState:
    if status is None:
        return AccessState.ERROR
    if status == 200:
        return AccessState.ACCESSIBLE
    if status == 401:
        return AccessState.AUTH_REQUIRED
    if status == 403:
        return AccessState.DENIED
    if status == 404:
        return AccessState.NOT_FOUND
    return AccessState.UNKNOWN
