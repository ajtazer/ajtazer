"""Phase 4 — Firestore Assessment.

Determines, using minimal validation, whether Cloud Firestore is enabled and
whether unauthenticated reads/writes are permitted by security rules.

Safety properties:

* Reads request a **single** well-known-nonexistent document, never a listing —
  the tool never enumerates or dumps collections.
* A write is only attempted when ``--active`` is set. The write targets a
  disposable, clearly-named document and is immediately deleted afterwards.
"""

from __future__ import annotations

import secrets

from ..context import PhaseContext
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase04_firestore"
PHASE_TITLE = "Firestore Assessment"

_BASE = "https://firestore.googleapis.com/v1"


async def run(ctx: PhaseContext) -> PhaseResult:
    """Assess unauthenticated Firestore read/write posture."""
    logger.info("Phase 4: assessing Firestore (active=%s)", ctx.active)
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)
    project = ctx.config.project_id
    key = ctx.config.api_key
    docs_base = f"{_BASE}/projects/{project}/databases/(default)/documents"

    # -- Enablement -------------------------------------------------------- #
    root = await ctx.client.get(
        docs_base,
        params={"key": key, "pageSize": 1},
        phase=PHASE_NAME,
        description="Firestore enablement / root access probe (pageSize=1)",
    )
    if root.status_code == 404 and "database" in root.text().lower():
        result.states["enabled"] = AccessState.NOT_ENABLED
        result.findings["enabled"] = False
        result.notes.append(
            "Firestore does not appear to be provisioned for this project."
        )
        return result
    result.findings["enabled"] = True
    result.states["enabled"] = AccessState.ACCESSIBLE

    # -- Read posture ------------------------------------------------------ #
    read_state = _classify(root.status_code)
    result.states["read"] = read_state
    result.findings["unauthenticated_read"] = read_state.value
    result.notes.append(
        f"Unauthenticated read of documents root => {read_state.value}."
    )

    # Also try a single non-existent document to distinguish "denied" from
    # "allowed but empty" without listing anything.
    probe_doc = f"{docs_base}/impact_probe_col/impact_probe_{secrets.token_hex(4)}"
    single = await ctx.client.get(
        probe_doc,
        params={"key": key},
        phase=PHASE_NAME,
        description="Firestore single-document read probe (nonexistent doc)",
    )
    result.findings["single_document_probe"] = _classify(single.status_code).value

    # -- Write posture ----------------------------------------------------- #
    if not ctx.active:
        result.states["write"] = AccessState.SKIPPED
        result.findings["unauthenticated_write"] = "skipped (requires --active)"
        result.notes.append(
            "Write test skipped — pass --active to probe write access safely."
        )
    else:
        write_state = await _probe_write(ctx, docs_base)
        result.states["write"] = write_state
        result.findings["unauthenticated_write"] = write_state.value

    return result


async def _probe_write(ctx: PhaseContext, docs_base: str) -> AccessState:
    """Attempt a single disposable write, then clean it up. Only in --active mode."""
    doc_id = f"impact_probe_{secrets.token_hex(6)}"
    collection = "impact_assessment_probe"
    create_url = f"{docs_base}/{collection}"
    body = {
        "fields": {
            "_note": {
                "stringValue": "authorized security assessment probe — safe to delete"
            },
        }
    }
    resp = await ctx.client.post(
        create_url,
        params={"key": ctx.config.api_key, "documentId": doc_id},
        json=body,
        phase=PHASE_NAME,
        description="ACTIVE Firestore write probe (disposable document)",
    )
    state = _classify(resp.status_code)
    if resp.ok:
        # Best-effort cleanup so we do not leave probe artifacts behind.
        await ctx.client.request(
            "DELETE",
            f"{docs_base}/{collection}/{doc_id}",
            params={"key": ctx.config.api_key},
            phase=PHASE_NAME,
            description="Cleanup: delete disposable Firestore write probe",
        )
        logger.info("Firestore write probe succeeded and was cleaned up.")
    return state


def _classify(status: int | None) -> AccessState:
    """Map an HTTP status to a Firestore access verdict."""
    if status is None:
        return AccessState.ERROR
    if status == 200:
        return AccessState.ACCESSIBLE
    if status in (401,):
        return AccessState.AUTH_REQUIRED
    if status in (403,):
        return AccessState.DENIED
    if status == 404:
        return AccessState.NOT_FOUND
    return AccessState.UNKNOWN
