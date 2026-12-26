"""Orchestration: run every phase in order against a single credential.

This is the engine the CLI calls. It owns the assessment lifecycle, the Rich
progress bar, and the safe/optional flag gating. It never contains transport or
parsing details — those live in the per-phase modules.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)

from . import (
    analysis,
    phase1_jwt,
    phase2_discovery,
    phase3_permissions,
    phase4_database,
    phase5_storage,
    phase6_auth,
    phase7_matrix,
    phase9_attribution,
    reporting,
)
from .http_client import SupabaseHTTPClient
from .logging_config import get_logger
from .models import Assessment


def _fingerprint(key: str) -> str:
    """Return a short, non-reversible fingerprint of the key for evidence.

    We never persist the raw key; a truncated SHA-256 lets analysts correlate
    reports referring to the same credential without leaking it further.
    """
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:16]}…(len={len(key)})"


async def run_assessment(
    *,
    supabase_url: str,
    supabase_key: str,
    out_dir: Path,
    console: Console,
    write_probes: bool = False,
    active: bool = False,
    authorization: dict[str, str] | None = None,
) -> Assessment:
    """Execute all nine phases and write the evidence bundle.

    Args:
        supabase_url: Target project base URL.
        supabase_key: The leaked credential to assess.
        out_dir: Directory to write reports/logs/screenshots into.
        console: Shared Rich console.
        write_probes: Enable optional non-destructive write/delete validation.
        active: Enable optional real-user auth actions (signup).
        authorization: The operator's confirmation, recorded in the report.

    Returns:
        The fully-populated :class:`Assessment`.
    """
    log = get_logger()
    assessment = Assessment(
        supabase_url=supabase_url.rstrip("/"),
        key_fingerprint=_fingerprint(supabase_key),
        authorization=authorization,
    )

    # --- Phase 1 (local, no network) runs before we open a client ---
    log.info("Phase 1: credential identification")
    assessment.jwt = phase1_jwt.analyze_key(supabase_key)
    phase1_jwt.render_jwt(console, assessment.jwt)

    async with SupabaseHTTPClient(supabase_url, supabase_key) as client:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            # A coarse top-level task advanced once per phase (2..9).
            overall = progress.add_task("Assessing", total=8)

            # --- Phase 2: Project discovery ---
            progress.update(overall, description="Phase 2: project discovery")
            log.info("Phase 2: project discovery")
            assessment.project = await phase2_discovery.discover_project(
                client, assessment
            )
            progress.advance(overall)

            # --- Phase 3: Service permission enumeration ---
            progress.update(overall, description="Phase 3: service enumeration")
            log.info("Phase 3: service permission enumeration")
            service_probes = await phase3_permissions.enumerate_services(
                client, assessment
            )
            progress.advance(overall)

            # --- Phase 4: Database enumeration ---
            progress.update(overall, description="Phase 4: database enumeration")
            log.info("Phase 4: database enumeration")
            await phase4_database.enumerate_database(
                client,
                assessment,
                write_probes=write_probes,
                progress_cb=lambda: None,
            )
            progress.advance(overall)

            # --- Phase 5: Storage enumeration ---
            progress.update(overall, description="Phase 5: storage enumeration")
            log.info("Phase 5: storage enumeration")
            await phase5_storage.enumerate_storage(
                client,
                assessment,
                write_probes=write_probes,
                progress_cb=lambda: None,
            )
            progress.advance(overall)

            # --- Phase 6: Auth enumeration ---
            progress.update(overall, description="Phase 6: auth enumeration")
            log.info("Phase 6: auth enumeration")
            await phase6_auth.enumerate_auth(client, assessment, active=active)
            progress.advance(overall)

            # --- Phase 7: Privilege matrix (assemble service rows) ---
            progress.update(overall, description="Phase 7: privilege matrix")
            log.info("Phase 7: privilege matrix")
            analysis.synthesize_service_rows(assessment, service_probes)
            progress.advance(overall)

            # --- Phase 9: Attribution (built before reports so they include it) ---
            progress.update(overall, description="Phase 9: attribution")
            log.info("Phase 9: attribution assistance")
            assessment.attribution = phase9_attribution.build_attribution(assessment)
            progress.advance(overall)

            # --- Analysis + Phase 8: evidence/report generation ---
            progress.update(overall, description="Phase 8: evidence & reports")
            log.info("Analysis + Phase 8: evidence collection")
            for probe in assessment.probes:
                probe.curl = client.curls.get((probe.method, probe.url))
            analysis.build_findings(assessment)
            assessment.finished_at = datetime.now(timezone.utc).isoformat()
            reporting.write_reports(assessment, out_dir)
            progress.advance(overall)

    # Render the privilege matrix to the console after the progress bar closes.
    phase7_matrix.render_matrix(console, assessment)
    return assessment
