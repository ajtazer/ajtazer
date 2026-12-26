"""Phase 3 — Authentication Assessment.

Safely characterizes the project's Identity Toolkit (Firebase Auth) surface:

* Whether Identity Toolkit endpoints respond for this project.
* Which sign-in providers are publicly discoverable.
* Whether anonymous auth / email-password sign-up *appear* enabled.
* Availability of password-reset and email-verification endpoints.

By default this phase performs **no** mutating action. Actual account creation
(anonymous sign-in / email sign-up) is only attempted when the operator passes
``--active``; even then it uses a clearly-marked, disposable probe identity that is
deleted straight away. If that cleanup fails, the local id is reported.
"""

from __future__ import annotations

from ..classify import error_code
from ..context import PhaseContext
from ..httpclient import HttpResult
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase03_auth"
PHASE_TITLE = "Authentication Assessment"

_ITK = "https://identitytoolkit.googleapis.com/v1"
# A syntactically-valid but almost-certainly-nonexistent probe address. No
# request that carries it can create an account.
_PROBE_EMAIL = "impact-probe-donotuse@example.com"

# signUp errors that mean the provider refuses the operation...
_SIGNUP_OFF = {
    "OPERATION_NOT_ALLOWED",
    "ADMIN_ONLY_OPERATION",
    "PASSWORD_LOGIN_DISABLED",
}
# ...and those only reached once it has accepted it and is checking the payload.
_SIGNUP_ON = {"WEAK_PASSWORD", "PASSWORD_DOES_NOT_MEET_REQUIREMENTS", "EMAIL_EXISTS"}


async def run(ctx: PhaseContext) -> PhaseResult:
    """Assess the authentication surface without creating users (unless --active)."""
    logger.info("Phase 3: assessing authentication surface (active=%s)", ctx.active)
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)
    key = ctx.config.api_key

    # -- Endpoint responsiveness + provider discovery ---------------------- #
    # createAuthUri is a read-only lookup: given an identifier it returns the
    # registered sign-in providers for that identifier (or that it is new).
    auth_uri = await ctx.client.post(
        f"{_ITK}/accounts:createAuthUri",
        params={"key": key},
        json={"identifier": _PROBE_EMAIL, "continueUri": "http://localhost"},
        phase=PHASE_NAME,
        description="Identity Toolkit createAuthUri — endpoint responsiveness / provider discovery",
    )
    payload = auth_uri.json() or {}
    if error_code(payload) == "API_KEY_INVALID":
        result.states["identity_toolkit"] = AccessState.DENIED
        result.notes.append(
            "Identity Toolkit rejected the API key, so the sign-in surface cannot be "
            "reached with it."
        )
        return result

    itk_responsive = auth_uri.status_code in (200, 400)
    result.states["identity_toolkit"] = (
        AccessState.ACCESSIBLE if itk_responsive else AccessState.UNKNOWN
    )
    providers = payload.get("allProviders") or payload.get("signinMethods") or []
    result.findings["identity_toolkit_responsive"] = itk_responsive
    result.findings["discoverable_providers"] = providers

    # -- Email / password sign-up enabled? -------------------------------- #
    signup_state, signup_note = await _check_email_signup(ctx)
    result.findings["email_password_signup"] = signup_state
    result.notes.append(signup_note)

    # -- Anonymous auth indication ---------------------------------------- #
    anon_state, anon_note = await _check_anonymous(ctx)
    result.findings["anonymous_auth"] = anon_state
    result.notes.append(anon_note)

    # -- Password reset / email verification endpoint availability -------- #
    reset_available = await _check_oob(ctx, "PASSWORD_RESET")
    verify_available = await _check_oob(ctx, "VERIFY_EMAIL")
    result.findings["password_reset_endpoint"] = reset_available
    result.findings["email_verification_endpoint"] = verify_available

    logger.info(
        "Auth: providers=%s signup=%s anon=%s",
        providers,
        signup_state,
        anon_state,
    )
    return result


async def _check_email_signup(ctx: PhaseContext) -> tuple[str, str]:
    """Determine whether email/password sign-up is enabled.

    Read-only by default: we send a sign-up that cannot succeed and see which check
    rejects it. Only when ``--active`` is set do we complete a real sign-up, and
    then delete the disposable account.
    """
    key = ctx.config.api_key

    if not ctx.active:
        # Dry probe: one character is below the minimum password length the server
        # enforces, so no account can result. A disabled provider answers
        # OPERATION_NOT_ALLOWED before looking at the password; an enabled one gets
        # as far as WEAK_PASSWORD. Never send an empty body here: that is an
        # anonymous sign-in, and it creates a user.
        resp = await ctx.client.post(
            f"{_ITK}/accounts:signUp",
            params={"key": key},
            json={"email": _PROBE_EMAIL, "password": "x", "returnSecureToken": True},
            phase=PHASE_NAME,
            description="Email/password sign-up configuration probe (dry, no account created)",
        )
        code = error_code(resp.json())
        if code in _SIGNUP_OFF:
            return (
                "disabled",
                "Email/password sign-up appears DISABLED (operation not allowed).",
            )
        if code in _SIGNUP_ON:
            resp.proves(
                "Authentication: open email/password sign-up",
                f"{code} means the provider accepted the sign-up and only then refused "
                "the one-character password, so no account is created. A disabled "
                "provider returns OPERATION_NOT_ALLOWED.",
            )
            return (
                "likely-enabled",
                "Email/password sign-up appears ENABLED (endpoint accepted the operation; "
                "run with --active to confirm by creating a disposable account).",
            )
        return "unknown", f"Email/password sign-up inconclusive (code={code})."

    # Active mode: create a real, clearly-labeled disposable account.
    import secrets

    email = f"impact-probe+{secrets.token_hex(4)}@example.com"
    password = "Probe!" + secrets.token_urlsafe(12)
    resp = await ctx.client.post(
        f"{_ITK}/accounts:signUp",
        params={"key": key},
        json={"email": email, "password": password, "returnSecureToken": True},
        phase=PHASE_NAME,
        description="ACTIVE email/password sign-up (disposable account created)",
    )
    if resp.ok:
        resp.proves(
            "Authentication: open email/password sign-up",
            "An account was created. Re-running this creates it again.",
        )
        return (
            "ENABLED-CONFIRMED",
            f"Email/password sign-up is ENABLED — created disposable account {email}. "
            + await _delete_account(ctx, resp),
        )
    code = error_code(resp.json())
    return (
        "disabled" if code in _SIGNUP_OFF else "unknown",
        f"Email/password sign-up rejected in active mode (code={code}).",
    )


async def _check_anonymous(ctx: PhaseContext) -> tuple[str, str]:
    """Infer whether anonymous authentication is enabled."""
    key = ctx.config.api_key

    if not ctx.active:
        # We cannot fully confirm anonymous auth without signing in, which creates
        # an (anonymous) user. So by default we only report that it is untested.
        return (
            "not-tested",
            "Anonymous auth not tested in read-only mode (confirming it would create "
            "an anonymous user). Re-run with --active to test safely.",
        )

    resp = await ctx.client.post(
        f"{_ITK}/accounts:signUp",
        params={"key": key},
        json={"returnSecureToken": True},  # empty body == anonymous sign-in
        phase=PHASE_NAME,
        description="ACTIVE anonymous sign-in probe",
    )
    if resp.ok:
        resp.proves(
            "Authentication: open anonymous sign-in",
            "An anonymous account was created. Re-running this creates another one.",
        )
        return (
            "ENABLED-CONFIRMED",
            "Anonymous authentication is ENABLED — signed in as a new anonymous user. "
            + await _delete_account(ctx, resp),
        )
    code = error_code(resp.json())
    if code in _SIGNUP_OFF:
        return "disabled", "Anonymous authentication appears DISABLED."
    return "unknown", f"Anonymous auth inconclusive (code={code})."


async def _delete_account(ctx: PhaseContext, signup: HttpResult) -> str:
    """Delete the account ``signup`` just created and say how that went."""
    account = signup.json() or {}
    deleted = await ctx.client.post(
        f"{_ITK}/accounts:delete",
        params={"key": ctx.config.api_key},
        json={"idToken": account.get("idToken")},
        phase=PHASE_NAME,
        description="Cleanup: delete disposable auth account",
    )
    if deleted.ok:
        return "The account was deleted again."
    return (
        f"CLEANUP FAILED: delete the account with localId={account.get('localId')} "
        "during remediation."
    )


async def _check_oob(ctx: PhaseContext, oob_type: str) -> str:
    """Check availability of an out-of-band code endpoint (reset / verify).

    We deliberately target a non-existent probe email so that, even though this
    *can* trigger an email for a real address, our request cannot spam a real
    user. We only read whether the endpoint is reachable and how it responds.
    """
    resp = await ctx.client.post(
        f"{_ITK}/accounts:sendOobCode",
        params={"key": ctx.config.api_key},
        json={"requestType": oob_type, "email": _PROBE_EMAIL},
        phase=PHASE_NAME,
        description=f"OOB endpoint availability probe ({oob_type}, non-existent address)",
    )
    if resp.status_code in (200, 400):
        if error_code(resp.json()) == "OPERATION_NOT_ALLOWED":
            return "endpoint-disabled"
        return "available"
    return f"unknown (status={resp.status_code})"
