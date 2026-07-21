"""Phase 8 — Security Rule Validation.

Summarizes the *observed behavior* from the read/write probes to infer whether
Firestore, Realtime Database, and Storage security rules appear restrictive. This
phase draws no new traffic and never attempts to bypass rules — it interprets the
evidence already gathered by Phases 4–6.
"""

from __future__ import annotations

from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase08_rules"
PHASE_TITLE = "Security Rule Validation"


async def run(
    firestore: PhaseResult, rtdb: PhaseResult, storage: PhaseResult
) -> PhaseResult:
    """Interpret prior probe results into per-service rule posture."""
    logger.info("Phase 8: summarizing security rule posture")
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    result.findings["firestore_rules"] = _posture(
        firestore.states.get("read"), firestore.states.get("write")
    )
    result.findings["realtime_database_rules"] = _posture(
        rtdb.states.get("read"), rtdb.states.get("write")
    )
    result.findings["storage_rules"] = _posture(
        storage.states.get("read"),
        storage.states.get("upload"),
        extra=storage.states.get("list"),
    )

    for svc, verdict in result.findings.items():
        result.notes.append(f"{svc}: {verdict['assessment']}")
    return result


def _posture(
    read: AccessState | None,
    write: AccessState | None,
    extra: AccessState | None = None,
) -> dict:
    """Classify rule posture from read/write/list verdicts.

    Returns a dict with a coarse ``assessment`` plus the raw inputs so the report
    can show the reasoning.
    """
    states = [s for s in (read, write, extra) if s is not None]
    accessible = any(s is AccessState.ACCESSIBLE for s in states)
    restrictive = (
        all(
            s in (AccessState.DENIED, AccessState.AUTH_REQUIRED, AccessState.NOT_FOUND)
            for s in states
        )
        if states
        else None
    )

    if read is AccessState.ACCESSIBLE and write is AccessState.ACCESSIBLE:
        assessment = "OPEN — unauthenticated read AND write permitted (rules effectively public)."
    elif accessible:
        assessment = (
            "PARTIALLY OPEN — at least one unauthenticated operation is permitted."
        )
    elif restrictive:
        assessment = "RESTRICTIVE — unauthenticated access denied / requires auth."
    else:
        assessment = (
            "INCONCLUSIVE — insufficient signal (some probes skipped or errored)."
        )

    return {
        "assessment": assessment,
        "read": read.value if read else "not-tested",
        "write_or_upload": write.value if write else "not-tested",
        "list": extra.value if extra else None,
    }
