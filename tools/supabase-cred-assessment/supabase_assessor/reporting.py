"""Phase 8 — Evidence Collection and report generation.

Writes the full evidence set to the output directory:

    raw.json         Complete assessment (every probe, every result).
    summary.json     Compact machine-readable summary.
    report.md        Human-readable Markdown report.
    report.html      Self-contained styled HTML report.
    screenshots/     Placeholder directory for manual evidence.
    logs/            Populated by the logging subsystem.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

from .models import Assessment, Severity
from .phase7_matrix import matrix_headers, matrix_rows

# Colour used per severity in the HTML report and severity badges.
_SEVERITY_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "#b00020",
    Severity.HIGH: "#c93f12",
    Severity.MEDIUM: "#9a6700",
    Severity.LOW: "#2e7d32",
    Severity.INFO: "#546e7a",
}


# Reproduction commands shown per finding; the rest are in raw.json.
_MAX_REPRO = 5
_REPRO_SETUP = "export SUPABASE_KEY='<the leaked key>'"


def write_reports(assessment: Assessment, out_dir: Path) -> dict[str, Path]:
    """Write every evidence artefact and return a map of name -> path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "screenshots").mkdir(exist_ok=True)
    (out_dir / "logs").mkdir(exist_ok=True)

    paths: dict[str, Path] = {}

    # --- raw.json : the complete assessment object ---
    raw_path = out_dir / "raw.json"
    raw_path.write_text(
        json.dumps(assessment.to_dict(), indent=2, sort_keys=False),
        encoding="utf-8",
    )
    paths["raw"] = raw_path

    # --- summary.json : compact overview ---
    summary = _build_summary(assessment)
    summary_path = out_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    paths["summary"] = summary_path

    # --- report.md ---
    md_path = out_dir / "report.md"
    md_path.write_text(_render_markdown(assessment, summary), encoding="utf-8")
    paths["markdown"] = md_path

    # --- report.html ---
    html_path = out_dir / "report.html"
    html_path.write_text(_render_html(assessment, summary), encoding="utf-8")
    paths["html"] = html_path

    # README placeholder inside screenshots to explain its purpose.
    (out_dir / "screenshots" / "README.txt").write_text(
        "Place manual screenshots (dashboard, evidence) here.\n",
        encoding="utf-8",
    )
    return paths


def _authorization(assessment: Assessment) -> str:
    """Describe the recorded confirmation in one line."""
    auth = assessment.authorization
    if not auth:
        return "not recorded"
    return f"confirmed for {auth['target']} by {auth['method']}, {auth['confirmed_at']}"


def _build_summary(assessment: Assessment) -> dict:
    """Assemble the compact machine-readable summary."""
    return {
        "tool_version": assessment.tool_version,
        "started_at": assessment.started_at,
        "finished_at": assessment.finished_at,
        "supabase_url": assessment.supabase_url,
        "key_fingerprint": assessment.key_fingerprint,
        "authorization": assessment.authorization,
        "overall_risk": assessment.overall_risk.value,
        "credential": {
            "kind": assessment.jwt.key_kind,
            "role": assessment.jwt.role,
            "issuer": assessment.jwt.issuer,
            "project_ref": assessment.jwt.project_ref,
            "expires_at": assessment.jwt.expires_at,
            "is_expired": assessment.jwt.is_expired,
        },
        "counts": {
            "probes": len(assessment.probes),
            "tables": len(assessment.tables),
            "views": len(assessment.views),
            "rpc_functions": len(assessment.rpc_functions),
            "buckets": len(assessment.buckets),
            "resources_in_matrix": len(assessment.resources),
            "findings": len(assessment.findings),
        },
        "findings": [
            {"title": f.title, "severity": f.severity.value, "affected": f.affected}
            for f in assessment.findings
        ],
    }


def _render_markdown(assessment: Assessment, summary: dict) -> str:
    """Render the full Markdown report."""
    j = assessment.jwt
    lines: list[str] = []
    add = lines.append

    add("# Supabase Credential Impact Assessment\n")
    add(f"- **Generated:** {assessment.finished_at or assessment.started_at}")
    add(f"- **Target:** `{assessment.supabase_url}`")
    add(f"- **Key fingerprint:** `{assessment.key_fingerprint}`")
    add(f"- **Authorization:** {_authorization(assessment)}")
    add(f"- **Overall risk:** **{assessment.overall_risk.value.upper()}**\n")

    # Executive Summary
    add("## Executive Summary\n")
    add(
        f"An authorized impact assessment was performed against the Supabase "
        f"project at `{assessment.supabase_url}`. The leaked credential was "
        f"identified as a **{j.key_kind}** key"
        + (f" (role `{j.role}`)" if j.role else "")
        + f". The overall risk is rated **{assessment.overall_risk.value.upper()}**.\n"
    )
    add(
        f"The assessment issued {len(assessment.probes)} read-oriented probes "
        f"and inventoried {len(assessment.tables)} table(s), "
        f"{len(assessment.views)} view(s), {len(assessment.rpc_functions)} RPC "
        f"function(s), and {len(assessment.buckets)} storage bucket(s).\n"
    )

    # Risk Rating
    add("## Risk Rating\n")
    add(f"**{assessment.overall_risk.value.upper()}**\n")

    # Credential Details
    add("## Credential Details\n")
    add("| Field | Value |")
    add("| --- | --- |")
    for label, value in (
        ("Key kind", j.key_kind),
        ("Role", j.role),
        ("Issuer", j.issuer),
        ("Audience", j.audience),
        ("Subject", j.subject),
        ("Project ref", j.project_ref),
        ("Issued at", j.issued_at),
        ("Expires at", j.expires_at),
        ("Expired", j.is_expired),
    ):
        add(f"| {label} | `{value}` |")
    if j.custom_claims:
        add(f"\nCustom claims: `{json.dumps(j.custom_claims)}`\n")

    # Technical Findings
    add("\n## Technical Findings\n")
    add(
        "The commands under each finding are the exact requests behind it. The key is "
        f"not included; set it first:\n\n```bash\n{_REPRO_SETUP}\n```\n"
    )
    for i, f in enumerate(assessment.findings, 1):
        add(f"### {i}. {f.title}  \n**Severity:** {f.severity.value.upper()}\n")
        add(f"{f.description}\n")
        if f.affected:
            add("Affected resources:\n")
            for a in f.affected[:50]:
                add(f"- `{a}`")
            if len(f.affected) > 50:
                add(f"- … and {len(f.affected) - 50} more")
        for proof in f.repro[:_MAX_REPRO]:
            add(f"\n```bash\n{proof['curl']}\n```\n\nObserved: {proof['observed']}")
        if len(f.repro) > _MAX_REPRO:
            add(f"\n… and {len(f.repro) - _MAX_REPRO} more in `raw.json`.")
        add(f"\n**Recommended mitigation:** {f.recommendation}\n")

    # Affected Resources / Privilege Matrix
    add("## Affected Resources — Privilege Matrix\n")
    headers = matrix_headers()
    add("| " + " | ".join(headers) + " |")
    add("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in matrix_rows(assessment):
        add("| " + " | ".join(str(row.get(h, "")) for h in headers) + " |")

    # Evidence (probe log)
    add("\n## Evidence — Probe Log\n")
    add("| Phase | Label | Method | Status | Result |")
    add("| --- | --- | --- | --- | --- |")
    for p in assessment.probes:
        add(
            f"| {p.phase} | {p.label} | {p.method} | "
            f"{p.status_code if p.status_code is not None else '-'} | "
            f"{p.result.value} |"
        )

    # Attribution
    add("\n## Attribution Assistance\n")
    a = assessment.attribution
    add(f"- **Project ref:** `{a.project_ref}`")
    add(f"- **Issuer:** `{a.issuer}`")
    if a.bucket_names:
        add(f"- **Bucket names:** {', '.join(f'`{b}`' for b in a.bucket_names)}")
    if a.schema_names:
        add(f"- **Schemas:** {', '.join(f'`{s}`' for s in a.schema_names)}")
    if a.response_headers:
        add(f"- **Infra headers:** `{json.dumps(a.response_headers)}`")
    for note in a.notes:
        add(f"\n> {note}")

    # Recommended Mitigation (roll-up)
    add("\n## Recommended Mitigation (Summary)\n")
    add("1. **Rotate the leaked key immediately** in the Supabase dashboard.")
    add("2. Review and tighten Row Level Security on every exposed relation.")
    add("3. Audit access logs for use of the leaked credential.")
    add("4. Confirm no sensitive objects reside in public storage buckets.")
    add("5. Move secrets into a managed secret store and scan CI/CD history.\n")

    return "\n".join(lines)


def _render_html(assessment: Assessment, summary: dict) -> str:
    """Render a self-contained, styled HTML report (no external assets)."""
    risk = assessment.overall_risk
    risk_color = _SEVERITY_COLOR[risk]

    def esc(value: object) -> str:
        return html.escape(str(value))

    # Findings blocks
    findings_html = []
    for f in assessment.findings:
        color = _SEVERITY_COLOR[f.severity]
        affected = "".join(f"<li><code>{esc(a)}</code></li>" for a in f.affected[:50])
        repro = "".join(
            f"<pre>{esc(proof['curl'])}</pre>"
            f'<p class="muted">Observed: {esc(proof["observed"])}</p>'
            for proof in f.repro[:_MAX_REPRO]
        )
        if len(f.repro) > _MAX_REPRO:
            repro += f"<p>… and {len(f.repro) - _MAX_REPRO} more in raw.json.</p>"
        findings_html.append(
            f"""
            <div class="finding">
              <h3>{esc(f.title)}
                <span class="badge" style="background:{color}">
                  {esc(f.severity.value.upper())}</span>
              </h3>
              <p>{esc(f.description)}</p>
              <details><summary>Affected ({len(f.affected)})</summary>
                <ul>{affected}</ul></details>
              {repro}
              <p class="mitig"><strong>Mitigation:</strong> {esc(f.recommendation)}</p>
            </div>
            """
        )

    # Matrix table
    headers = matrix_headers()
    head_cells = "".join(f"<th>{esc(h)}</th>" for h in headers)
    matrix_body = []
    for row in matrix_rows(assessment):
        cells = "".join(
            f'<td class="cell cell-{esc(row.get(h, ""))}">{esc(row.get(h, ""))}</td>'
            for h in headers
        )
        matrix_body.append(f"<tr>{cells}</tr>")

    # Probe log
    probe_rows = []
    for p in assessment.probes:
        probe_rows.append(
            f"<tr><td>{esc(p.phase)}</td><td>{esc(p.label)}</td>"
            f"<td>{esc(p.method)}</td>"
            f"<td>{esc(p.status_code if p.status_code is not None else '-')}</td>"
            f"<td>{esc(p.result.value)}</td></tr>"
        )

    j = assessment.jwt
    cred_rows = "".join(
        f"<tr><th>{esc(k)}</th><td><code>{esc(v)}</code></td></tr>"
        for k, v in (
            ("Key kind", j.key_kind),
            ("Role", j.role),
            ("Issuer", j.issuer),
            ("Audience", j.audience),
            ("Subject", j.subject),
            ("Project ref", j.project_ref),
            ("Issued at", j.issued_at),
            ("Expires at", j.expires_at),
            ("Expired", j.is_expired),
        )
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Supabase Credential Impact Assessment</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 0; padding: 2rem; line-height: 1.5;
         background:#0f1115; color:#e6e6e6; }}
  h1,h2,h3 {{ line-height:1.2; }}
  h1 {{ border-bottom:2px solid {risk_color}; padding-bottom:.4rem; }}
  code {{ background:#1c1f26; padding:.1rem .3rem; border-radius:4px;
         font-size:.85em; word-break:break-all; }}
  pre {{ background:#1c1f26; padding:.6rem .8rem; border-radius:6px; font-size:.85rem;
        white-space:pre-wrap; overflow-wrap:anywhere; }}
  .risk {{ display:inline-block; padding:.35rem .8rem; border-radius:6px;
          color:#fff; font-weight:700; background:{risk_color}; }}
  table {{ border-collapse:collapse; width:100%; margin:1rem 0;
          overflow-x:auto; display:block; }}
  th,td {{ border:1px solid #2a2f3a; padding:.4rem .6rem; text-align:left;
          font-size:.9rem; }}
  th {{ background:#1c1f26; }}
  .badge {{ color:#fff; padding:.1rem .5rem; border-radius:10px;
           font-size:.7rem; vertical-align:middle; }}
  .finding {{ background:#161922; border:1px solid #2a2f3a;
             padding:.6rem 1rem; margin:.8rem 0; border-radius:6px; }}
  .mitig {{ color:#9fd; }}
  .cell {{ text-align:center; font-weight:700; }}
  .cell-success {{ color:#4caf50; }}
  .cell-denied,.cell-unauthorized {{ color:#e57373; }}
  .cell-not_found {{ color:#888; }}
  .cell-error,.cell-inconclusive,.cell-unknown {{ color:#ffb74d; }}
  .cell-skipped,.cell-not_tested {{ color:#7d8899; }}
  .muted {{ color:#9aa; font-size:.85rem; }}
</style></head><body>
<h1>Supabase Credential Impact Assessment</h1>
<p class="muted">Generated {esc(assessment.finished_at or assessment.started_at)}
 &middot; Target <code>{esc(assessment.supabase_url)}</code>
 &middot; Fingerprint <code>{esc(assessment.key_fingerprint)}</code>
 &middot; Authorization {esc(_authorization(assessment))}</p>
<p>Overall risk: <span class="risk">{esc(risk.value.upper())}</span></p>

<h2>Executive Summary</h2>
<p>An authorized impact assessment was performed against
<code>{esc(assessment.supabase_url)}</code>. The leaked credential was
identified as a <strong>{esc(j.key_kind)}</strong> key
{('(role <code>' + esc(j.role) + '</code>)') if j.role else ''}.
{len(assessment.probes)} read-oriented probes were issued, inventorying
{len(assessment.tables)} table(s), {len(assessment.views)} view(s),
{len(assessment.rpc_functions)} RPC(s) and {len(assessment.buckets)}
bucket(s).</p>

<h2>Credential Details</h2>
<table>{cred_rows}</table>

<h2>Technical Findings</h2>
<p>The commands under each finding are the exact requests behind it. The key is not
included; set it first:</p>
<pre>{esc(_REPRO_SETUP)}</pre>
{''.join(findings_html)}

<h2>Affected Resources — Privilege Matrix</h2>
<table><thead><tr>{head_cells}</tr></thead>
<tbody>{''.join(matrix_body)}</tbody></table>

<h2>Evidence — Probe Log</h2>
<table><thead><tr><th>Phase</th><th>Label</th><th>Method</th>
<th>Status</th><th>Result</th></tr></thead>
<tbody>{''.join(probe_rows)}</tbody></table>

<h2>Attribution Assistance</h2>
<ul>
  <li>Project ref: <code>{esc(assessment.attribution.project_ref)}</code></li>
  <li>Issuer: <code>{esc(assessment.attribution.issuer)}</code></li>
  <li>Buckets: <code>{esc(', '.join(assessment.attribution.bucket_names))}</code></li>
  <li>Schemas: <code>{esc(', '.join(assessment.attribution.schema_names))}</code></li>
</ul>
<p class="muted">{esc(' '.join(assessment.attribution.notes))}</p>

<h2>Recommended Mitigation</h2>
<ol>
  <li>Rotate the leaked key immediately in the Supabase dashboard.</li>
  <li>Review and tighten Row Level Security on every exposed relation.</li>
  <li>Audit access logs for use of the leaked credential.</li>
  <li>Confirm no sensitive objects reside in public storage buckets.</li>
  <li>Move secrets into a managed secret store; scan CI/CD history.</li>
</ol>
</body></html>"""
