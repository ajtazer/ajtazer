"""Assessment orchestrator — wires the phases together into a single run.

Responsibilities:

* Construct the shared :class:`PhaseContext` and HTTP client.
* Execute the phases in order, driving a rich progress bar.
* Collect attribution identifiers.
* Invoke risk synthesis and report generation.

The orchestrator is intentionally the only place that knows the *order* of the
phases; individual phases remain decoupled.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from . import __version__, reporting
from .context import PhaseContext
from .httpclient import AsyncHttpClient
from .logging_setup import get_logger
from .models import AssessmentResult, FirebaseConfig
from .phases import (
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

logger = get_logger()


async def run_assessment(
    config: FirebaseConfig,
    out_dir: Path,
    *,
    active: bool = False,
    storage_write: bool = False,
    function_names: list[str] | None = None,
    regions: list[str] | None = None,
    console: Console | None = None,
    authorization: dict[str, str] | None = None,
) -> AssessmentResult:
    """Run the full 10-phase assessment and write report artifacts.

    Args:
        config: Validated Firebase configuration.
        out_dir: Output directory for reports and logs.
        active: Enable mutating probes (auth/firestore/rtdb writes).
        storage_write: Enable the storage upload/delete probe.
        function_names: Explicit HTTPS function names to assess (never brute-forced).
        regions: Cloud Functions regions to construct endpoints for.
        console: Optional shared rich console.
        authorization: The operator's confirmation, recorded in the report.

    Returns:
        The fully-populated :class:`AssessmentResult`.
    """
    console = console or Console()
    result = AssessmentResult(
        tool_version=__version__,
        active_mode=active,
        storage_write_mode=storage_write,
        authorization=authorization,
        config=config.sanitized(),
    )

    async with AsyncHttpClient(result.evidence) as client:
        ctx = PhaseContext(
            config=config,
            client=client,
            console=console,
            active=active,
            storage_write=storage_write,
        )

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Assessing exposed credential…", total=9)

            # Phase 1 — identification
            progress.update(task, description="Phase 1 · Credential identification")
            p1 = await phase01_identify.run(ctx)
            result.phases[p1.name] = p1
            progress.advance(task)

            # Phase 2 — fingerprint
            progress.update(task, description="Phase 2 · Project fingerprinting")
            p2 = await phase02_fingerprint.run(ctx)
            result.phases[p2.name] = p2
            progress.advance(task)

            # Phase 3 — authentication
            progress.update(task, description="Phase 3 · Authentication assessment")
            p3 = await phase03_auth.run(ctx)
            result.phases[p3.name] = p3
            progress.advance(task)

            # Phase 4 — Firestore
            progress.update(task, description="Phase 4 · Firestore assessment")
            p4 = await phase04_firestore.run(ctx)
            result.phases[p4.name] = p4
            progress.advance(task)

            # Phase 5 — Realtime Database
            progress.update(task, description="Phase 5 · Realtime Database assessment")
            p5 = await phase05_rtdb.run(ctx)
            result.phases[p5.name] = p5
            progress.advance(task)

            # Phase 6 — Cloud Storage
            progress.update(task, description="Phase 6 · Cloud Storage assessment")
            p6 = await phase06_storage.run(ctx)
            result.phases[p6.name] = p6
            progress.advance(task)

            # Phase 7 — Cloud Functions
            progress.update(task, description="Phase 7 · Cloud Functions assessment")
            p7 = await phase07_functions.run(
                ctx, function_names=function_names, regions=regions
            )
            result.phases[p7.name] = p7
            progress.advance(task)

            # Phase 8 — Security rule validation (interprets 4/5/6)
            progress.update(task, description="Phase 8 · Security rule validation")
            p8 = await phase08_rules.run(p4, p5, p6)
            result.phases[p8.name] = p8
            progress.advance(task)

            # Phase 9 — Privilege matrix
            progress.update(task, description="Phase 9 · Privilege matrix")
            p9, matrix = phase09_matrix.build(p3, p4, p5, p6, p7)
            result.phases[p9.name] = p9
            result.privilege_matrix = matrix
            progress.advance(task)

    # Attribution + synthesis + reporting (Phase 10)
    result.attribution = _build_attribution(config, p7)
    reporting.synthesize(result)
    reporting.write_reports(result, out_dir)
    return result


def _build_attribution(config: FirebaseConfig, functions_phase) -> dict:
    """Collect non-sensitive identifiers that help locate the affected project."""
    fn_endpoints = [
        f.get("endpoint") for f in functions_phase.findings.get("functions", [])
    ]
    return {
        "project_id": config.project_id,
        "app_id": config.app_id,
        "auth_domain": config.auth_domain,
        "storage_bucket": config.storage_bucket,
        "database_url": config.database_url,
        "messaging_sender_id": config.messaging_sender_id,
        "measurement_id": config.measurement_id,
        "function_endpoints": [e for e in fn_endpoints if e] or None,
        "console_url": f"https://console.firebase.google.com/project/{config.project_id}/overview",
    }
