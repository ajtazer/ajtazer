"""Phase 6 — Auth Enumeration.

Safely inspects the GoTrue auth service. The primary source of truth is the
``/auth/v1/settings`` endpoint, which is intentionally public and reveals
whether signup, magic links, and external providers are enabled without any
side effects.

The admin user-listing endpoint is probed read-only. Real users are **never**
created unless the operator explicitly passes ``--active``.
"""

from __future__ import annotations

import uuid
from typing import Any

from .classify import classify_response
from .http_client import SupabaseHTTPClient
from .models import AccessResult, Assessment, ProbeRecord, ResourcePermissions


async def enumerate_auth(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    *,
    active: bool,
) -> dict[str, Any]:
    """Probe auth capabilities. Returns a summary dict of what was found."""
    summary: dict[str, Any] = {}

    settings = await _probe_settings(client, assessment)
    if settings:
        summary["signup_enabled"] = not settings.get("disable_signup", False)
        summary["mailer_autoconfirm"] = settings.get("mailer_autoconfirm")
        # Magic link availability is implied by the email provider being on.
        external = settings.get("external", {})
        summary["email_provider"] = external.get("email")
        summary["phone_provider"] = external.get("phone")
        summary["external_providers"] = sorted(
            k for k, v in external.items() if v and k not in {"email", "phone"}
        )

    # Endpoint existence probes (no accounts created).
    summary["password_reset_endpoint"] = await _probe_endpoint(
        client, assessment, "auth/v1/recover", "Password reset (recover) endpoint"
    )
    summary["magic_link_endpoint"] = await _probe_endpoint(
        client, assessment, "auth/v1/magiclink", "Magic link endpoint"
    )
    summary["otp_endpoint"] = await _probe_endpoint(
        client, assessment, "auth/v1/otp", "OTP endpoint"
    )

    # Admin user listing — a service_role key would succeed here (high risk).
    admin_perms = ResourcePermissions(name="auth.admin.users", kind="endpoint")
    summary["admin_users_listing"] = await _probe_admin_users(
        client, assessment, admin_perms
    )
    assessment.resources.append(admin_perms)

    if active:
        summary["signup_active_test"] = await _active_signup_test(client, assessment)
    else:
        summary["signup_active_test"] = "skipped (no --active flag)"

    return summary


async def _probe_settings(
    client: SupabaseHTTPClient, assessment: Assessment
) -> dict[str, Any] | None:
    """Fetch the public GoTrue settings document."""
    probe = ProbeRecord(
        phase="auth",
        label="GoTrue auth settings",
        method="GET",
        url=client.url("auth/v1/settings"),
        result=AccessResult.ERROR,
    )
    result_body: dict[str, Any] | None = None
    try:
        response = await client.request("GET", "auth/v1/settings")
        result, detail = classify_response(response)
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        body = response.json()
        if isinstance(body, dict):
            result_body = body
            probe.sample = {
                "disable_signup": body.get("disable_signup"),
                "providers": sorted(
                    k for k, v in body.get("external", {}).items() if v
                ),
            }
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)
    return result_body


async def _probe_endpoint(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    path: str,
    label: str,
) -> str:
    """Check that an auth endpoint exists without triggering an email/account.

    We send an empty body: a present endpoint returns 4xx (validation error),
    an absent one returns 404. No recipient is supplied, so no email is sent.
    """
    probe = ProbeRecord(
        phase="auth",
        label=label,
        method="POST",
        url=client.url(path),
        result=AccessResult.ERROR,
    )
    verdict = "unknown"
    try:
        response = await client.request("POST", path, json_body={})
        probe.status_code = response.status_code
        if response.status_code == 404:
            probe.result = AccessResult.NOT_FOUND
            verdict = "absent"
        else:
            # Any non-404 means the route is wired up and responding.
            probe.result = AccessResult.SUCCESS
            verdict = "present"
        probe.detail = f"HTTP {response.status_code} => {verdict}"
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)
    return verdict


async def _probe_admin_users(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
) -> str:
    """Probe the admin user-listing endpoint read-only (page size 1)."""
    probe = ProbeRecord(
        phase="auth",
        label="Admin user listing (/auth/v1/admin/users)",
        method="GET",
        url=client.url("auth/v1/admin/users"),
        result=AccessResult.ERROR,
    )
    verdict = "denied"
    try:
        response = await client.request(
            "GET", "auth/v1/admin/users", params={"page": "1", "per_page": "1"}
        )
        result, detail = classify_response(response)
        perms.select = result
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        if result is AccessResult.SUCCESS:
            verdict = "PERMITTED (admin access)"
            body = response.json()
            # Record only the count, never any user PII.
            if isinstance(body, dict) and isinstance(body.get("users"), list):
                probe.sample = {"users_visible": len(body["users"])}
        else:
            verdict = detail
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)
    return verdict


async def _active_signup_test(
    client: SupabaseHTTPClient, assessment: Assessment
) -> str:
    """OPTIONAL (--active): attempt a real signup with a disposable address.

    This genuinely creates an auth user if signup is open, so it is gated
    behind --active and clearly labelled. The address is uniquely namespaced.
    """
    email = f"assessment-probe+{uuid.uuid4().hex}@example.invalid"
    probe = ProbeRecord(
        phase="auth",
        label="[ACTIVE] Real signup attempt (disposable address)",
        method="POST",
        url=client.url("auth/v1/signup"),
        result=AccessResult.ERROR,
    )
    verdict = "unknown"
    try:
        response = await client.request(
            "POST",
            "auth/v1/signup",
            json_body={"email": email, "password": uuid.uuid4().hex},
        )
        result, detail = classify_response(response)
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        verdict = (
            "signup SUCCEEDED — a user may have been created; review and purge"
            if result is AccessResult.SUCCESS
            else f"signup blocked ({detail})"
        )
        probe.error = (
            f"NOTE: probe address {email} — remove any created user."
            if result is AccessResult.SUCCESS
            else None
        )
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)
    return verdict
