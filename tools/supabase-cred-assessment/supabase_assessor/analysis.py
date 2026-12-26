"""Risk analysis: turn raw probe results into findings and an overall rating.

This module contains the judgement layer. It reads the populated assessment and
produces the security findings and the single overall risk rating that drive
the executive summary.
"""

from __future__ import annotations

from .models import (
    AccessResult,
    Assessment,
    Finding,
    ProbeRecord,
    ResourcePermissions,
    Severity,
)

# Severity ordering used to compute the overall (maximum) rating.
_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def synthesize_service_rows(
    assessment: Assessment, service_probes: list[ProbeRecord]
) -> None:
    """Add endpoint-level rows to the matrix for Realtime and Edge Functions."""
    for probe in service_probes:
        if "Realtime" in probe.label:
            row = ResourcePermissions(name="realtime", kind="endpoint")
            row.realtime_access = (
                AccessResult.SUCCESS
                if probe.result is AccessResult.SUCCESS
                else probe.result
            )
            assessment.resources.append(row)
        elif "Edge Functions" in probe.label:
            row = ResourcePermissions(name="functions-gateway", kind="endpoint")
            row.functions_invoke = (
                AccessResult.SUCCESS
                if probe.result is AccessResult.SUCCESS
                else probe.result
            )
            assessment.resources.append(row)


def _repro(assessment: Assessment, method: str, *paths: str) -> list[dict[str, str]]:
    """Return the recorded requests to ``paths``, as commands with their outcome."""
    probes = {
        p.url: p
        for p in assessment.probes
        if p.method == method and p.curl and p.status_code
    }
    urls = [f"{assessment.supabase_url}/{path}" for path in paths]
    return [
        {"curl": str(probes[url].curl), "observed": str(probes[url].detail)}
        for url in urls
        if url in probes
    ]


def build_findings(assessment: Assessment) -> None:
    """Populate ``assessment.findings`` and set ``assessment.overall_risk``."""
    findings: list[Finding] = []

    # --- Credential class ---
    # The role only matters while the project accepts the key. Anything a
    # dead-looking key can still reach is reported by its own finding below.
    expired = bool(assessment.jwt.is_expired)
    codes = [p.status_code for p in assessment.probes if p.status_code]
    accepted = any(200 <= code < 300 for code in codes)
    if not accepted and (expired or 401 in codes):
        findings.append(
            Finding(
                title=(
                    "Leaked key is expired"
                    if expired
                    else "Leaked key is refused by the project"
                ),
                severity=Severity.INFO,
                description=(
                    "The key's exp claim is in the past and no request made with it "
                    "succeeded."
                    if expired
                    else "The project answered HTTP 401 and no request made with the "
                    "key succeeded, so it has most likely been revoked or rotated."
                ),
                affected=[assessment.supabase_url],
                recommendation="No live access; still rotate as hygiene.",
                repro=_repro(assessment, "GET", "rest/v1/"),
            )
        )
    elif assessment.jwt.key_kind in {"service_role", "secret"}:
        findings.append(
            Finding(
                title="Leaked credential is a privileged service key",
                severity=Severity.CRITICAL,
                description=(
                    "The credential is a service_role / secret key, which "
                    "bypasses Row Level Security and grants full read/write "
                    "access to the database, storage, and auth admin APIs."
                ),
                affected=[assessment.supabase_url],
                recommendation=(
                    "Rotate this key immediately in the Supabase dashboard and "
                    "invalidate the old one. Audit access logs for use of the "
                    "leaked key."
                ),
                repro=_repro(assessment, "GET", "rest/v1/"),
            )
        )
    elif assessment.jwt.key_kind in {"anon", "publishable"}:
        findings.append(
            Finding(
                title="Leaked credential is an anon/publishable key",
                severity=Severity.MEDIUM,
                description=(
                    "Anon/publishable keys are designed to be public but rely "
                    "entirely on Row Level Security to be safe. Any data "
                    "readable below is exposed to the whole internet."
                ),
                affected=[assessment.supabase_url],
                recommendation=(
                    "Confirm RLS is enabled and correct on every exposed table. "
                    "Rotate the key if the exposure is unexpected."
                ),
                repro=_repro(assessment, "GET", "rest/v1/"),
            )
        )

    # --- Readable data surface ---
    # A 2xx SELECT only proves exposure if it actually returned a row. An empty
    # body (200 []) is the secure RLS default — reachable, but nothing exposed —
    # so it is reported separately as INFO below, never as "publicly readable".
    readable = [
        r
        for r in assessment.resources
        if r.kind in {"table", "view"}
        and r.select is AccessResult.SUCCESS
        and r.select_row_present
    ]
    if readable:
        sev = (
            Severity.CRITICAL
            if assessment.jwt.key_kind in {"service_role", "secret"}
            else Severity.HIGH
        )
        findings.append(
            Finding(
                title=f"{len(readable)} relation(s) readable with this credential",
                severity=sev,
                description=(
                    "SELECT returned at least one row on the listed relations. "
                    "For an anon key this means the data is publicly readable."
                ),
                affected=[r.name for r in readable],
                recommendation=(
                    "Review Row Level Security policies on each relation; "
                    "restrict or rotate as appropriate."
                ),
                repro=_repro(
                    assessment, "GET", *(f"rest/v1/{r.name}" for r in readable)
                ),
            )
        )

    reachable_empty = [
        r
        for r in assessment.resources
        if r.kind in {"table", "view"}
        and r.select is AccessResult.SUCCESS
        and not r.select_row_present
    ]
    if reachable_empty:
        findings.append(
            Finding(
                title=(
                    f"{len(reachable_empty)} relation(s) reachable but returned "
                    "no rows"
                ),
                severity=Severity.INFO,
                description=(
                    "SELECT was accepted but returned zero rows — the "
                    "expected result when Row Level Security is enabled with no "
                    "anon policy, or when the relation is simply empty. No data "
                    "was exposed through this credential."
                ),
                affected=[r.name for r in reachable_empty],
                recommendation=(
                    "Confirm an RLS policy (not mere emptiness) withheld the "
                    "rows, and keep RLS enabled on every exposed relation."
                ),
                repro=_repro(
                    assessment, "GET", *(f"rest/v1/{r.name}" for r in reachable_empty)
                ),
            )
        )

    # --- Writable data surface ---
    writable = [
        r
        for r in assessment.resources
        if r.kind == "table" and AccessResult.SUCCESS in {r.insert, r.update, r.delete}
    ]
    if writable:
        findings.append(
            Finding(
                title=f"{len(writable)} relation(s) accept writes with this credential",
                severity=Severity.CRITICAL,
                description=(
                    "Non-destructive write probes indicate INSERT/UPDATE/DELETE "
                    "would be permitted on the listed relations."
                ),
                affected=[r.name for r in writable],
                recommendation=(
                    "Lock down write policies immediately and rotate the key."
                ),
            )
        )

    # --- Storage exposure ---
    public_buckets = [b for b in assessment.buckets if b.get("public")]
    if public_buckets:
        findings.append(
            Finding(
                title=f"{len(public_buckets)} public storage bucket(s)",
                severity=Severity.MEDIUM,
                description="Public buckets serve their objects without auth.",
                affected=[b.get("id") or b.get("name", "") for b in public_buckets],
                recommendation=("Confirm no sensitive objects live in public buckets."),
                repro=_repro(assessment, "GET", "storage/v1/bucket"),
            )
        )
    writable_buckets = [
        r
        for r in assessment.resources
        if r.kind == "bucket"
        and AccessResult.SUCCESS in {r.storage_write, r.storage_delete}
    ]
    if writable_buckets:
        findings.append(
            Finding(
                title=f"{len(writable_buckets)} storage bucket(s) accept writes/deletes",
                severity=Severity.HIGH,
                description="Optional write/delete probes succeeded on storage.",
                affected=[r.name for r in writable_buckets],
                recommendation="Restrict storage policies and rotate the key.",
                repro=[
                    {"curl": str(p.curl), "observed": str(p.detail)}
                    for p in assessment.probes
                    if p.label.startswith("[OPTIONAL] Upload")
                    and p.result is AccessResult.SUCCESS
                ],
            )
        )

    # --- Auth admin exposure ---
    admin = next(
        (r for r in assessment.resources if r.name == "auth.admin.users"), None
    )
    if admin and admin.select is AccessResult.SUCCESS:
        findings.append(
            Finding(
                title="Auth admin user listing is accessible",
                severity=Severity.CRITICAL,
                description=(
                    "The credential can enumerate users via the admin API — a "
                    "strong indicator of a service_role key exposure."
                ),
                affected=["auth/v1/admin/users"],
                recommendation="Rotate the key now and review auth audit logs.",
                repro=_repro(assessment, "GET", "auth/v1/admin/users"),
            )
        )

    if not findings:
        findings.append(
            Finding(
                title="No access could be demonstrated with this credential",
                severity=Severity.INFO,
                description=(
                    "The credential did not yield read/write access in the "
                    "checks performed. It may be expired, revoked, or tightly "
                    "scoped by RLS."
                ),
                affected=[assessment.supabase_url],
                recommendation="Rotate as hygiene and confirm revocation.",
            )
        )

    assessment.findings = findings
    assessment.overall_risk = max(
        (f.severity for f in findings), key=lambda s: _ORDER[s], default=Severity.INFO
    )
