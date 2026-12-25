"""End-to-end tests: the whole assessment against an in-memory Firebase project.

``FakeProject`` answers the way Google's own emulators do (firebase-tools,
``src/emulator/auth/operations.ts`` and ``src/emulator/storage/files.ts``): rules
are checked before existence, and a sign-up without an email is an anonymous
sign-in. No network, no real project.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from functools import partial

import httpx
import pytest
from rich.console import Console

from firebase_impact.models import FirebaseConfig, RiskLevel
from firebase_impact.orchestrator import run_assessment

KEY = "AIza-not-a-real-key"
_RealAsyncClient = httpx.AsyncClient


def _error(message: str, code: int = 400, **extra) -> httpx.Response:
    return httpx.Response(
        code, json={"error": {"code": code, "message": message, **extra}}
    )


@dataclass
class FakeProject:
    """One Firebase project; ``accounts`` is what a run left behind on it."""

    key_live: bool = True
    anonymous: bool = False
    email: bool = False
    firestore: str = "locked"  # open / locked / absent
    storage: tuple[str, ...] = ()  # rules that allow: get / list
    accounts: set[str] = field(default_factory=set)
    created: int = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "identitytoolkit.googleapis.com":
            return self._identity_toolkit(path, request)
        if host == "firestore.googleapis.com":
            if self.firestore == "absent":
                return _error("The database (default) does not exist for project", 404)
            if self.firestore == "locked":
                return _error("Missing or insufficient permissions.", 403)
            return _error('Document "x" not found.', 404)
        if host == "firebasestorage.googleapis.com":
            if path.endswith("/o"):
                allowed, found = "list" in self.storage, httpx.Response(200, json={})
            else:
                allowed, found = "get" in self.storage, _error("Not Found.", 404)
            return found if allowed else _error("Permission denied.", 403)
        return httpx.Response(404)

    def _identity_toolkit(self, path: str, request: httpx.Request) -> httpx.Response:
        if not self.key_live:
            return _error(
                "API key not valid. Please pass a valid API key.",
                status="INVALID_ARGUMENT",
                details=[{"reason": "API_KEY_INVALID", "domain": "googleapis.com"}],
            )
        body = json.loads(request.content or b"{}")
        if path.endswith("accounts:signUp"):
            return self._sign_up(body)
        if path.endswith("accounts:delete"):
            self.accounts.discard(body["idToken"])
        return httpx.Response(200, json={})

    def _sign_up(self, body: dict) -> httpx.Response:
        if body.get("email") or body.get("password"):
            if not body.get("password"):
                return _error("MISSING_PASSWORD")
            if not self.email:
                return _error("OPERATION_NOT_ALLOWED")
            if len(body["password"]) < 6:
                return _error(
                    "WEAK_PASSWORD : Password should be at least 6 characters"
                )
        elif not self.anonymous:
            return _error("ADMIN_ONLY_OPERATION")
        self.created += 1
        token = f"id-token-{self.created}"
        self.accounts.add(token)
        return httpx.Response(
            200,
            json={"idToken": token, "refreshToken": "refresh-secret", "localId": "u1"},
        )


@pytest.fixture
def assess(monkeypatch, tmp_path):
    def run(project: FakeProject, **flags):
        client = partial(_RealAsyncClient, transport=httpx.MockTransport(project))
        monkeypatch.setattr(httpx, "AsyncClient", client)
        config = FirebaseConfig(project_id="demo-project", api_key=KEY)
        console = Console(quiet=True)
        return asyncio.run(run_assessment(config, tmp_path, console=console, **flags))

    return run


# --- Data-plane verdicts --------------------------------------------------- #
def test_open_firestore_is_flagged(assess) -> None:
    result = assess(FakeProject(firestore="open"))
    assert result.privilege_matrix["Firestore"]["Read"] == "accessible"
    assert result.affected_services == ["Firestore (unauthenticated read)"]
    assert result.overall_risk is RiskLevel.HIGH


def test_locked_project_is_denied(assess) -> None:
    result = assess(FakeProject())
    assert result.privilege_matrix["Firestore"]["Read"] == "denied"
    assert result.privilege_matrix["Storage"]["Read"] == "denied"
    assert result.overall_risk is RiskLevel.LOW


def test_missing_firestore_database_is_not_a_public_read(assess) -> None:
    result = assess(FakeProject(firestore="absent"))
    assert result.privilege_matrix["Firestore"]["Read"] == "not_enabled"
    assert result.overall_risk is RiskLevel.LOW


@pytest.mark.parametrize("rule", ["get", "list"])
def test_public_storage_is_flagged(assess, rule: str) -> None:
    """Public object reads and a public listing are each an exposure on their own."""
    result = assess(FakeProject(storage=(rule,)))
    assert result.affected_services == ["Cloud Storage (public access)"]
    assert result.overall_risk is RiskLevel.HIGH


# --- Authentication -------------------------------------------------------- #
@pytest.mark.parametrize("anonymous", [True, False])
@pytest.mark.parametrize(
    ("email", "verdict"), [(True, "likely-enabled"), (False, "disabled")]
)
def test_read_only_signup_probe(assess, anonymous, email, verdict) -> None:
    """It reports email sign-up, not anonymous auth, and never creates an account."""
    project = FakeProject(anonymous=anonymous, email=email)
    result = assess(project)
    assert result.privilege_matrix["Authentication"]["Email/password signup"] == verdict
    assert project.created == 0


def test_active_mode_deletes_the_accounts_it_creates(assess) -> None:
    project = FakeProject(anonymous=True, email=True)
    result = assess(project, active=True)
    auth = result.privilege_matrix["Authentication"]
    assert (
        auth["Email/password signup"] == auth["Anonymous auth"] == "ENABLED-CONFIRMED"
    )
    assert project.created == 2
    assert project.accounts == set()


def test_revoked_key_is_not_reported_live(assess) -> None:
    result = assess(FakeProject(key_live=False))
    assert result.phases["phase01_identify"].findings["api_key_valid"] is False
    assert result.privilege_matrix["Authentication"]["Configuration reachable"] == (
        "denied"
    )
    assert "credential is live" not in result.executive_summary
