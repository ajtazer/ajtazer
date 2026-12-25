"""Phase 9 — Privilege Matrix.

Condenses every phase's verdicts into a single permissions matrix keyed by
service, suitable for at-a-glance review and for the report tables.
"""

from __future__ import annotations

from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase09_matrix"
PHASE_TITLE = "Privilege Matrix"


def _v(result: PhaseResult, key: str, default: str = "not-tested") -> str:
    """Fetch a finding value, falling back to a state value, then to a default."""
    if key in result.findings and result.findings[key] is not None:
        val = result.findings[key]
        return val.value if isinstance(val, AccessState) else str(val)
    if key in result.states:
        return result.states[key].value
    return default


def _service_default(result: PhaseResult, *enablement_keys: str) -> str:
    """Honest fallback verdict for a service whose capability probes never ran.

    When a phase short-circuits — Firestore not provisioned, no Realtime Database
    URL, no reachable Storage bucket — its per-capability states are never set. The
    matrix should then report *why* (``not_enabled`` / ``not_found``) instead of the
    bare ``not-tested``, which misleadingly implies the test was merely skipped.
    """
    for key in enablement_keys:
        state = result.states.get(key)
        if state in (AccessState.NOT_ENABLED, AccessState.NOT_FOUND, AccessState.ERROR):
            return state.value
    return "not-tested"


def build(
    auth: PhaseResult,
    firestore: PhaseResult,
    rtdb: PhaseResult,
    storage: PhaseResult,
    functions: PhaseResult,
) -> tuple[PhaseResult, dict[str, dict[str, str]]]:
    """Build the privilege matrix and return it alongside a PhaseResult."""
    logger.info("Phase 9: building privilege matrix")
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    fn_list = functions.findings.get("functions", [])
    public_fns = [f for f in fn_list if f.get("state") == AccessState.ACCESSIBLE.value]
    auth_fns = [f for f in fn_list if f.get("authentication_required")]

    firestore_na = _service_default(firestore, "enabled")
    rtdb_na = _service_default(rtdb, "available")
    storage_na = _service_default(storage, "accessible")

    matrix: dict[str, dict[str, str]] = {
        "Firestore": {
            "Read": _v(firestore, "read", firestore_na),
            "Write": _v(firestore, "write", firestore_na),
        },
        "Realtime Database": {
            "Read": _v(rtdb, "read", rtdb_na),
            "Write": _v(rtdb, "write", rtdb_na),
        },
        "Storage": {
            "List": _v(storage, "list", storage_na),
            "Read": _v(storage, "read", storage_na),
            "Upload": _v(storage, "upload", storage_na),
            "Delete": _v(storage, "delete", storage_na),
        },
        "Authentication": {
            "Configuration reachable": _v(auth, "identity_toolkit"),
            "Anonymous auth": str(auth.findings.get("anonymous_auth", "not-tested")),
            "Email/password signup": str(
                auth.findings.get("email_password_signup", "not-tested")
            ),
        },
        "Functions": {
            "Public endpoints": str(len(public_fns)),
            "Auth-required endpoints": str(len(auth_fns)),
        },
    }
    result.findings["matrix"] = matrix
    return result, matrix
