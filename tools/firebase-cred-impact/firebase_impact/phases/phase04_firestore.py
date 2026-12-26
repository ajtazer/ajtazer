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

from ..classify import READABLE_404, classify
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

    # -- Enablement + read posture ---------------------------------------- #
    # Probe a single, near-certainly-nonexistent *document* rather than the bare
    # `/documents` collection root. The root-list endpoint returns Google's
    # generic 404 HTML error page for perfectly healthy projects (its boilerplate
    # even contains the word "database"), which previously produced a false
    # "Firestore not provisioned" verdict. A specific-document GET instead returns
    # a structured Firestore API response we can classify unambiguously:
    #   200 -> public read | 401 -> auth required | 403 -> denied by rules
    #   404 (document absent) -> reachable, rules permit the read
    #   404 (database absent) -> Firestore genuinely not provisioned
    probe_doc = f"{docs_base}/impact_probe_col/impact_probe_{secrets.token_hex(4)}"
    single = await ctx.client.get(
        probe_doc,
        params={"key": key},
        phase=PHASE_NAME,
        description="Firestore single-document read probe (nonexistent doc)",
    )

    if single.status_code == 404 and _database_absent(single):
        result.states["enabled"] = AccessState.NOT_ENABLED
        result.findings["enabled"] = False
        result.notes.append(
            "Firestore does not appear to be provisioned for this project."
        )
        return result

    if single.status_code is None:
        # Transport failure — we cannot conclude anything about enablement.
        result.states["enabled"] = AccessState.UNKNOWN
        result.findings["enabled"] = "unknown"
        result.notes.append(
            "Firestore enablement could not be determined (transport error)."
        )
        return result

    result.findings["enabled"] = True
    result.states["enabled"] = AccessState.ACCESSIBLE

    # The probe doc is near-certainly absent and Firestore's existence is already
    # established above, so a 404 here means the database was reachable and the
    # rules did not deny the read (public read) — map it to ACCESSIBLE. A genuine
    # denial surfaces as a 403.
    read_state = classify(single.status_code, missing_is_accessible=True)
    result.states["read"] = read_state
    result.findings["unauthenticated_read"] = read_state.value
    result.findings["single_document_probe"] = read_state.value
    if read_state is AccessState.ACCESSIBLE:
        single.proves("Firestore: unauthenticated read", READABLE_404)
        result.notes.append(
            "Unauthenticated document read reached Firestore and was permitted "
            "(probe doc absent, but the rules did not deny the read — public read)."
        )
    else:
        result.notes.append(f"Unauthenticated document read => {read_state.value}.")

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
    state = classify(resp.status_code)
    if resp.ok:
        resp.proves(
            "Firestore: unauthenticated write",
            "The document was created, then deleted. Re-running this creates it again.",
        )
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


def _database_absent(resp) -> bool:
    """True only when a 404 specifically means the Firestore database is not provisioned.

    Firestore returns 404 both for "the requested document does not exist" (a
    reachable, healthy database) and for "the (default) database does not exist for
    this project" (Firestore never enabled). Only the latter should suppress the
    read/write probes, so we inspect the structured error message to tell them
    apart rather than treating every 404 as "not enabled".
    """
    body = resp.json()
    message = ""
    if isinstance(body, dict):
        message = str((body.get("error") or {}).get("message", ""))
    message = (message or resp.text()).lower()
    # e.g. "The database (default) does not exist for project ..."
    return "database" in message and (
        "does not exist" in message or "has not been" in message
    )
