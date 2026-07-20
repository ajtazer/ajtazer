"""Assessment phases.

Each phase exposes a single ``async def run(ctx: PhaseContext) -> PhaseResult``
coroutine. They are orchestrated in order by :mod:`firebase_impact.orchestrator`.
Phases are intentionally independent and side-effect-free (aside from network
probes and evidence capture) so they can be reasoned about in isolation.
"""

from __future__ import annotations

from . import (
    phase01_identify,
    phase02_fingerprint,
    phase03_auth,
    phase04_firestore,
    phase05_rtdb,
    phase06_storage,
    phase07_functions,
    phase08_rules,
    phase09_matrix,
)

__all__ = [
    "phase01_identify",
    "phase02_fingerprint",
    "phase03_auth",
    "phase04_firestore",
    "phase05_rtdb",
    "phase06_storage",
    "phase07_functions",
    "phase08_rules",
    "phase09_matrix",
]
