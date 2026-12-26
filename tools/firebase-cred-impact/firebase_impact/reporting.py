"""Phase 10 — Evidence Collection & Report Generation.

Consumes the fully-populated :class:`AssessmentResult` and emits the deliverables:

* ``report.md``       — human-readable Markdown report
* ``report.html``     — self-contained styled HTML report
* ``summary.json``    — compact machine-readable summary
* ``raw_results.json``— full structured output incl. sanitized evidence
* ``logs/``           — populated by the logging subsystem during the run

It also derives the overall risk rating, affected-services list, executive
summary, and recommended mitigations from the observed access states.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .logging_setup import get_logger
from .models import AccessState, AssessmentResult, RiskLevel

logger = get_logger()

PHASE_NAME = "phase10_report"


# --------------------------------------------------------------------------- #
# Risk synthesis
# --------------------------------------------------------------------------- #
def synthesize(result: AssessmentResult) -> None:
    """Populate risk rating, affected services, executive summary and mitigations.

    Mutates ``result`` in place.
    """
    matrix = result.privilege_matrix
    affected: list[str] = []
    risk_scores: list[int] = []

    def score(state: str, *, write: bool = False) -> int:
        """Numeric severity for a single capability verdict."""
        if state == AccessState.ACCESSIBLE.value:
            return 4 if write else 3
        if state in (AccessState.AUTH_REQUIRED.value, AccessState.DENIED.value):
            return 1
        return 0

    # Firestore / RTDB
    for svc in ("Firestore", "Realtime Database"):
        caps = matrix.get(svc, {})
        r, w = caps.get("Read", ""), caps.get("Write", "")
        s = max(score(r), score(w, write=True))
        risk_scores.append(s)
        if s >= 3:
            affected.append(
                f"{svc} (unauthenticated {'write' if score(w, write=True) >= 4 else 'read'})"
            )

    # Storage
    st = matrix.get("Storage", {})
    s = max(
        score(st.get("List", "")),
        score(st.get("Read", "")),
        score(st.get("Upload", ""), write=True),
        score(st.get("Delete", ""), write=True),
    )
    risk_scores.append(s)
    if s >= 3:
        affected.append("Cloud Storage (public access)")

    # Auth
    auth = matrix.get("Authentication", {})
    if (
        str(auth.get("Anonymous auth", "")).startswith("ENABLED")
        or "enabled" in str(auth.get("Email/password signup", "")).lower()
    ):
        risk_scores.append(3)
        affected.append("Authentication (self-service account creation)")
    elif auth.get("Configuration reachable") == AccessState.ACCESSIBLE.value:
        risk_scores.append(1)

    # Functions
    fns = matrix.get("Functions", {})
    if fns.get("Public endpoints", "0") not in ("0", ""):
        risk_scores.append(2)
        affected.append("Cloud Functions (public HTTPS endpoints)")

    peak = max(risk_scores) if risk_scores else 0
    result.overall_risk = {
        4: RiskLevel.CRITICAL,
        3: RiskLevel.HIGH,
        2: RiskLevel.MEDIUM,
        1: RiskLevel.LOW,
        0: RiskLevel.INFO,
    }[peak]
    result.affected_services = affected or [
        "No unauthenticated data-plane access observed."
    ]
    result.executive_summary = _exec_summary(result, peak)
    result.mitigations = _mitigations(result)


def _exec_summary(result: AssessmentResult, peak: int) -> str:
    cfg = result.config
    key_valid = result.phases.get("phase01_identify")
    validity = "unknown"
    if key_valid:
        v = key_valid.findings.get("api_key_valid")
        validity = {True: "LIVE", False: "invalid/revoked", None: "unknown"}.get(
            v, "unknown"
        )

    verdict = {
        4: "The exposed credential grants UNAUTHENTICATED WRITE access to project data — this is a critical exposure requiring immediate remediation.",
        3: "The exposed credential grants UNAUTHENTICATED READ access to project data and/or self-service authentication — a high-severity exposure.",
        2: "The exposed credential exposes reachable but access-controlled services; limited unauthenticated surface was observed.",
        1: "No unauthenticated data access was observed; the assessed data-plane services appear to enforce authentication.",
        0: "No unauthenticated data-plane access was observed for the assessed services.",
    }[peak]

    return (
        f"An authorized impact assessment was performed against Firebase project "
        f"'{cfg.get('project_id')}' using the exposed Web API key (status: {validity}). "
        f"{verdict} Note that a Firebase Web API key is a client identifier, not a secret; "
        f"impact is governed by the project's Security Rules and enabled sign-in providers, "
        f"which this assessment measured directly."
    )


def _mitigations(result: AssessmentResult) -> list[str]:
    """Recommend mitigations tailored to the observed exposure."""
    m: list[str] = []
    matrix = result.privilege_matrix

    def open_(svc: str, cap: str) -> bool:
        return matrix.get(svc, {}).get(cap) == AccessState.ACCESSIBLE.value

    if open_("Firestore", "Read") or open_("Firestore", "Write"):
        m.append(
            "Firestore: tighten Security Rules to deny unauthenticated access "
            "(`allow read, write: if request.auth != null;` at minimum) and audit for prior data exposure."
        )
    if open_("Realtime Database", "Read") or open_("Realtime Database", "Write"):
        m.append(
            'Realtime Database: replace permissive rules with `{ "rules": { ".read": "auth != null", ".write": "auth != null" } }` '
            "and review historical access logs."
        )
    if any(open_("Storage", cap) for cap in ("List", "Read", "Upload")):
        m.append(
            "Cloud Storage: restrict Storage Security Rules to authenticated principals and "
            "review bucket contents for sensitive objects."
        )
    auth = matrix.get("Authentication", {})
    if str(auth.get("Anonymous auth", "")).startswith("ENABLED"):
        m.append(
            "Authentication: disable Anonymous sign-in if unused; it currently allows self-service identities."
        )
    if "enabled" in str(auth.get("Email/password signup", "")).lower():
        m.append(
            "Authentication: disable open Email/Password sign-up or enforce email verification and abuse controls."
        )

    # Always-applicable guidance.
    m.extend(
        [
            "Apply Firebase App Check and API key application restrictions (HTTP referrer / app package) "
            "so the key can only be used by your legitimate apps.",
            "Rotate the exposed API key and remove it from the leaked location (repo, client bundle, CI, secrets store).",
            "Enable Cloud Audit Logs and review access during the exposure window for signs of misuse.",
            "Add the leaked value to secret-scanning / pre-commit hooks to prevent recurrence.",
        ]
    )
    return m


# --------------------------------------------------------------------------- #
# Artifact writers
# --------------------------------------------------------------------------- #
def write_reports(result: AssessmentResult, out_dir: Path) -> dict[str, Path]:
    """Write all report artifacts and return a mapping of name -> path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    result.finished_at = datetime.now(timezone.utc).isoformat()

    raw_path = out_dir / "raw_results.json"
    summary_path = out_dir / "summary.json"
    md_path = out_dir / "report.md"
    html_path = out_dir / "report.html"

    raw_path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    summary_path.write_text(json.dumps(_summary(result), indent=2), encoding="utf-8")
    md_path.write_text(_render_markdown(result), encoding="utf-8")
    html_path.write_text(_render_html(result), encoding="utf-8")

    logger.info("Reports written to %s", out_dir)
    return {
        "raw_results.json": raw_path,
        "summary.json": summary_path,
        "report.md": md_path,
        "report.html": html_path,
    }


def _authorization(result: AssessmentResult) -> str:
    """Describe the recorded confirmation in one line."""
    auth = result.authorization
    if not auth:
        return "not recorded"
    return f"confirmed for {auth['target']} by {auth['method']}, {auth['confirmed_at']}"


def _summary(result: AssessmentResult) -> dict:
    return {
        "project_id": result.config.get("project_id"),
        "authorization": result.authorization,
        "overall_risk": result.overall_risk.value,
        "affected_services": result.affected_services,
        "api_key_valid": (
            result.phases.get("phase01_identify", {}).findings.get("api_key_valid")
            if "phase01_identify" in result.phases
            else None
        ),
        "privilege_matrix": result.privilege_matrix,
        "attribution": result.attribution,
        "active_mode": result.active_mode,
        "storage_write_mode": result.storage_write_mode,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "executive_summary": result.executive_summary,
    }


_REPRO_INTRO = (
    "Each command is the exact request behind a finding. The key is not included; "
    "set it first:"
)
_REPRO_SETUP = "export FIREBASE_API_KEY='<the exposed key>'"


# --------------------------------------------------------------------------- #
# Markdown rendering
# --------------------------------------------------------------------------- #
def _render_markdown(result: AssessmentResult) -> str:
    lines: list[str] = []
    a = lines.append

    a("# Firebase Exposed-Credential Impact Assessment\n")
    a(f"- **Project ID:** `{result.config.get('project_id')}`")
    a(f"- **Overall risk:** **{result.overall_risk.value.upper()}**")
    a(
        f"- **Assessment mode:** {'ACTIVE (mutating probes enabled)' if result.active_mode else 'READ-ONLY'}"
        f"{' + storage-write' if result.storage_write_mode else ''}"
    )
    a(f"- **Authorization:** {_authorization(result)}")
    a(f"- **Started:** {result.started_at}")
    a(f"- **Finished:** {result.finished_at}\n")

    a("## Executive Summary\n")
    a(result.executive_summary + "\n")

    a("## Risk Rating\n")
    a(f"**{result.overall_risk.value.upper()}**\n")

    a("## Affected Services\n")
    for s in result.affected_services:
        a(f"- {s}")
    a("")

    proofs = [ev for ev in result.evidence if ev.proves]
    if proofs:
        a("## Reproduction\n")
        a(f"{_REPRO_INTRO}\n\n```bash\n{_REPRO_SETUP}\n```\n")
        for ev in proofs:
            a(f"### {ev.proves}\n\n```bash\n{ev.curl}\n```\n")
            a(f"Observed: `HTTP {ev.status_code}`. {ev.note}\n")

    a("## Observed Permissions (Privilege Matrix)\n")
    for svc, caps in result.privilege_matrix.items():
        a(f"### {svc}")
        a("| Capability | Verdict |")
        a("| --- | --- |")
        for cap, verdict in caps.items():
            a(f"| {cap} | `{verdict}` |")
        a("")

    a("## Attribution Identifiers\n")
    a("Non-sensitive identifiers to help locate the affected project:\n")
    for k, v in result.attribution.items():
        if v:
            a(f"- **{k}:** `{v}`")
    a("")

    a("## Recommended Mitigations\n")
    for i, m in enumerate(result.mitigations, 1):
        a(f"{i}. {m}")
    a("")

    a("## Evidence\n")
    a(
        f"Total sanitized observations: {len(result.evidence)}. "
        "Full request/response evidence is in `raw_results.json` and `logs/assessment.log`.\n"
    )
    a("| Phase | Description | Method | Status |")
    a("| --- | --- | --- | --- |")
    for ev in result.evidence:
        a(f"| {ev.phase} | {ev.description} | {ev.method} | {ev.status_code} |")
    a("")

    a("---")
    a(
        "_Generated by firebase-impact-tool. API key is a client identifier; "
        "impact is governed by Security Rules and enabled providers._"
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# HTML rendering (self-contained, no external assets)
# --------------------------------------------------------------------------- #
_RISK_COLORS = {
    RiskLevel.CRITICAL: "#b00020",
    RiskLevel.HIGH: "#c93f12",
    RiskLevel.MEDIUM: "#9a6700",
    RiskLevel.LOW: "#2e7d32",
    RiskLevel.INFO: "#546e7a",
}


def _render_html(result: AssessmentResult) -> str:
    esc = html.escape
    color = _RISK_COLORS[result.overall_risk]

    def matrix_html() -> str:
        parts = []
        for svc, caps in result.privilege_matrix.items():
            rows = "".join(
                f"<tr><td>{esc(cap)}</td><td><code>{esc(str(v))}</code></td></tr>"
                for cap, v in caps.items()
            )
            parts.append(
                f"<h3>{esc(svc)}</h3><table><tr><th>Capability</th><th>Verdict</th></tr>{rows}</table>"
            )
        return "".join(parts)

    attribution = "".join(
        f"<li><b>{esc(k)}:</b> <code>{esc(str(v))}</code></li>"
        for k, v in result.attribution.items()
        if v
    )
    mitigations = "".join(f"<li>{esc(m)}</li>" for m in result.mitigations)
    affected = "".join(f"<li>{esc(s)}</li>" for s in result.affected_services)
    repro = "".join(
        f"<h3>{esc(ev.proves or '')}</h3><pre>{esc(ev.curl or '')}</pre>"
        f"<p>Observed: <code>HTTP {ev.status_code}</code>. {esc(ev.note or '')}</p>"
        for ev in result.evidence
        if ev.proves
    )
    if repro:
        repro = (
            f"<h2>Reproduction</h2><p>{esc(_REPRO_INTRO)}</p>"
            f"<pre>{esc(_REPRO_SETUP)}</pre>{repro}"
        )
    evidence_rows = "".join(
        f"<tr><td>{esc(ev.phase)}</td><td>{esc(ev.description)}</td>"
        f"<td>{esc(ev.method)}</td><td>{esc(str(ev.status_code))}</td></tr>"
        for ev in result.evidence
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Firebase Impact Assessment — {esc(str(result.config.get('project_id')))}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 2rem;
          line-height: 1.5; max-width: 960px; margin-inline: auto; }}
  h1 {{ font-size: 1.6rem; }}
  .risk {{ display:inline-block; padding:.3rem .8rem; border-radius:6px; color:#fff;
           background:{color}; font-weight:700; letter-spacing:.03em; }}
  table {{ border-collapse: collapse; width: 100%; margin:.5rem 0 1.5rem; }}
  th, td {{ border: 1px solid #8883; padding:.4rem .6rem; text-align:left; font-size:.92rem; }}
  th {{ background:#8881; }}
  code {{ background:#8882; padding:.1rem .3rem; border-radius:4px; }}
  pre {{ background:#8882; padding:.6rem .8rem; border-radius:6px; font-size:.85rem;
         white-space:pre-wrap; overflow-wrap:anywhere; }}
  .card {{ border:1px solid #8883; border-radius:10px; padding:1rem 1.2rem; margin:1rem 0; }}
  .muted {{ opacity:.75; font-size:.85rem; }}
  ul {{ margin:.4rem 0; }}
</style></head><body>
<h1>Firebase Exposed-Credential Impact Assessment</h1>
<div class="card">
  <p><b>Project ID:</b> <code>{esc(str(result.config.get('project_id')))}</code></p>
  <p><b>Overall Risk:</b> <span class="risk">{esc(result.overall_risk.value.upper())}</span></p>
  <p><b>Mode:</b> {'ACTIVE (mutating probes)' if result.active_mode else 'READ-ONLY'}
     {'+ storage-write' if result.storage_write_mode else ''}</p>
  <p><b>Authorization:</b> {esc(_authorization(result))}</p>
  <p class="muted">Started {esc(result.started_at)} · Finished {esc(str(result.finished_at))}</p>
</div>

<h2>Executive Summary</h2>
<p>{esc(result.executive_summary)}</p>

<h2>Affected Services</h2>
<ul>{affected}</ul>

{repro}

<h2>Observed Permissions</h2>
{matrix_html()}

<h2>Attribution Identifiers</h2>
<ul>{attribution}</ul>

<h2>Recommended Mitigations</h2>
<ol>{mitigations}</ol>

<h2>Evidence <span class="muted">({len(result.evidence)} observations)</span></h2>
<table><tr><th>Phase</th><th>Description</th><th>Method</th><th>Status</th></tr>{evidence_rows}</table>

<p class="muted">Generated by firebase-impact-tool. A Firebase Web API key is a client
identifier, not a secret — impact is governed by Security Rules and enabled sign-in providers.</p>
</body></html>"""
