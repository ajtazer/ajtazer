"""Phase 9 — Attribution Assistance.

Collects only **non-sensitive** identifiers that let the owning team trace the
credential through their own systems (Supabase dashboard, IaC, CI/CD secret
stores, audit logs). The tool deliberately does NOT try to identify the human
who created the key through any unsupported means — it merely surfaces the
identifiers an administrator already has authority to look up.
"""

from __future__ import annotations

from .models import Assessment, Attribution


def build_attribution(assessment: Assessment) -> Attribution:
    """Assemble the attribution bundle from data gathered in earlier phases."""
    attribution = Attribution()

    attribution.project_ref = (
        assessment.project.project_ref or assessment.jwt.project_ref
    )
    attribution.issuer = assessment.jwt.issuer

    # Non-sensitive JWT claims useful for correlation (role, ref, iss, iat/exp).
    attribution.jwt_claims = {
        "role": assessment.jwt.role,
        "ref": assessment.jwt.project_ref,
        "issuer": assessment.jwt.issuer,
        "audience": assessment.jwt.audience,
        "issued_at": assessment.jwt.issued_at,
        "expires_at": assessment.jwt.expires_at,
        "key_kind": assessment.jwt.key_kind,
    }

    attribution.schema_names = list(assessment.schemas)
    attribution.service_names = sorted(
        {p.phase for p in assessment.probes}
    )
    attribution.bucket_names = [
        b.get("id") or b.get("name", "") for b in assessment.buckets
    ]
    attribution.edge_function_names = list(assessment.edge_functions)

    # A curated subset of response headers that identify the infra/deployment.
    interesting = (
        "server",
        "cf-ray",
        "x-served-by",
        "fly-region",
        "content-profile",
        "x-postgrest-version",
        "via",
    )
    attribution.response_headers = {
        k: v
        for k, v in assessment.project.server_headers.items()
        if k in interesting
    }

    # API identifiers administrators can pivot on.
    attribution.api_identifiers = [
        v for v in (assessment.project.supabase_url, attribution.project_ref) if v
    ]

    attribution.notes = [
        "These identifiers are intended for the owning team to locate the "
        "credential in the Supabase dashboard (Project Settings > API), in "
        "infrastructure-as-code, in CI/CD secret stores, and in access/audit "
        "logs.",
        "This tool does not and cannot attribute the key to a specific person; "
        "use the project reference and issuance timestamps against your own "
        "audit trail to determine ownership.",
    ]
    return attribution
