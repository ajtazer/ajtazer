"""End-to-end tests: the whole assessment against an in-memory Firebase project.

``FakeProject`` answers the way Google's own emulators do (firebase-tools,
``src/emulator/auth/operations.ts`` and ``src/emulator/storage/files.ts``): rules
are checked before existence, and a sign-up without an email is an anonymous
sign-in. No network, no real project.
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

from firebase_impact.cli import app
from firebase_impact.models import FirebaseConfig, RiskLevel
from firebase_impact.orchestrator import run_assessment

KEY = "AIza-not-a-real-key"
RTDB = "https://demo-project-default-rtdb.firebaseio.com"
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
    storage: tuple[str, ...] = ()  # rules that allow: get / list / create / delete
    rtdb: str = "locked"  # open / locked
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
                # Google sometimes echoes the caller's key in an error.
                return _error(f"Permission denied for consumer api_key:{KEY}", 403)
            if request.method != "GET":
                return httpx.Response(200, json={})
            return _error('Document "x" not found.', 404)
        if host == "firebasestorage.googleapis.com":
            rule = {"POST": "create", "DELETE": "delete"}.get(
                request.method, "list" if path.endswith("/o") else "get"
            )
            if rule not in self.storage:
                return _error("Permission denied.", 403)
            missing = _error("Not Found.", 404)
            return missing if rule == "get" else httpx.Response(200, json={})
        if host.endswith(".firebaseio.com"):
            if self.rtdb == "locked":
                return httpx.Response(401, json={"error": "Permission denied"})
            return httpx.Response(200, json={"users": True})
        if host.endswith(".cloudfunctions.net"):
            return httpx.Response(200, json={})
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
    def run(project, bucket: str | None = None, **flags):
        client = partial(_RealAsyncClient, transport=httpx.MockTransport(project))
        monkeypatch.setattr(httpx, "AsyncClient", client)
        config = FirebaseConfig(
            project_id="demo-project",
            api_key=KEY,
            database_url=RTDB,
            storage_bucket=bucket,
        )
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


# --- Authorization gate ----------------------------------------------------- #
@pytest.fixture
def cli(monkeypatch, tmp_path):
    """Run the real CLI against a locked project; returns (result, requests, report)."""

    def run(*args: str, typed: str = "", project: FakeProject | None = None):
        requests: list[httpx.Request] = []
        project = project or FakeProject()

        def record(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return project(request)

        client = partial(_RealAsyncClient, transport=httpx.MockTransport(record))
        monkeypatch.setattr(httpx, "AsyncClient", client)
        argv = ["assess", "-p", "demo-project", "-k", KEY, "-o", str(tmp_path), *args]
        result = CliRunner().invoke(app, argv, input=typed)
        report = tmp_path / "raw_results.json"
        return (
            result,
            requests,
            json.loads(report.read_text("utf-8")) if requests else None,
        )

    return run


@pytest.mark.parametrize("typed", ["", "\n", "y\n", "other-project\n"])
def test_nothing_is_sent_without_authorization(cli, typed) -> None:
    result, requests, _report = cli(typed=typed)
    assert result.exit_code != 0
    assert requests == []


@pytest.mark.parametrize(
    ("args", "typed", "method"),
    [
        (["--i-am-authorized"], "", "flag"),
        ([], "demo-project\n", "typed target"),
    ],
)
def test_authorization_is_recorded_in_the_report(cli, args, typed, method) -> None:
    result, requests, report = cli(*args, typed=typed)
    assert result.exit_code == 0, result.output
    assert requests
    assert report["authorization"]["method"] == method
    assert report["authorization"]["target"] == "demo-project"


# --- Reproduction ----------------------------------------------------------- #
def _shell_args(command: str, cwd: Path, **env: str) -> list[str]:
    """What a real shell hands to curl when ``command`` is pasted into it."""
    done = subprocess.run(
        ["sh", "-c", 'curl() { printf "%s\\n" "$@"; }\n' + command],
        cwd=cwd,
        env={**os.environ, **env},
        capture_output=True,
        encoding="utf-8",
        check=True,
    )
    return done.stdout.splitlines()


def _curl_call(args: list[str]) -> tuple[str, str, str]:
    """Return the (method, url, body) that curl would send for ``args``."""
    options = dict(zip(args, args[1:]))
    (url,) = [arg for arg in args if arg.startswith("https://")]
    return options.get("-X", "GET"), url, options.get("--data-raw", "")


needs_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")


WIDE_OPEN = dict(
    firestore="open",
    rtdb="open",
    storage=("get", "list", "create", "delete"),
    email=True,
    anonymous=True,
)


@needs_sh
@pytest.mark.parametrize("active", [False, True])
def test_every_finding_has_a_working_reproduction(assess, tmp_path, active) -> None:
    sent: list[tuple[str, str, str]] = []
    project = FakeProject(**WIDE_OPEN)

    def record(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, str(request.url), request.content.decode()))
        return project(request)

    result = assess(record, active=active, storage_write=active, function_names=["api"])
    proofs = [ev for ev in result.evidence if ev.proves]
    services = {service.split(" (")[0] for service in result.affected_services}
    assert {ev.proves.split(":")[0] for ev in proofs} == services

    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    page = html.unescape((tmp_path / "report.html").read_text(encoding="utf-8"))
    for ev in proofs:
        assert f"### {ev.proves}\n\n```bash\n{ev.curl}\n```" in markdown
        assert ev.curl in page
        args = _shell_args(ev.curl, tmp_path, FIREBASE_API_KEY=KEY)
        assert _curl_call(args) in sent


@needs_sh
def test_reproduction_cannot_run_code_from_a_leaked_config(assess, tmp_path) -> None:
    # $IFS stands in for a space, which would be percent-encoded and so harmless.
    hostile = "x';touch$IFS.pwned;'$(touch$IFS.pwned)"
    result = assess(FakeProject(storage=("get",)), bucket=hostile)
    (proof,) = [ev for ev in result.evidence if ev.proves]
    assert len(_shell_args(proof.curl, tmp_path)) == 2  # -i and one URL
    assert not (tmp_path / ".pwned").exists()


def test_no_artifact_holds_the_key_or_a_token(cli, tmp_path) -> None:
    for project in (FakeProject(**WIDE_OPEN), FakeProject()):
        flags = ["--i-am-authorized", "--active", "--storage-write", "-v"]
        assert cli(*flags, project=project)[0].exit_code == 0
        written = [p for p in tmp_path.rglob("*") if p.is_file()]
        assert {"report.md", "raw_results.json", "assessment.log"} <= {
            p.name for p in written
        }
        for path in written:
            text = path.read_text(encoding="utf-8")
            for secret in (KEY, "id-token-", "refresh-secret"):
                assert secret not in text, path.name


# --- Browser port ----------------------------------------------------------- #
NODE = shutil.which("node")
PAGE = Path(__file__).parents[1] / "web" / "index.html"

# Just enough DOM for the page to run, and a fetch() that asks the FakeProject.
_BROWSER = """
const make = () => ({style: {}, kids: [], value: "", checked: false,
  addEventListener() {}, append(...kids) { this.kids.push(...kids); }});
const nodes = {};
globalThis.document = {createElement: make, createTextNode: (t) => ({textContent: t, kids: []}),
  getElementById: (id) => (nodes[id] ??= make())};
const realFetch = fetch;
globalThis.fetch = (url, o = {}) => realFetch("%s", {method: "POST",
  body: JSON.stringify({url, method: o.method || "GET", body: o.body || ""})});
"""
_RUN = """
(async () => {
  $("projectId").value = "demo-project"; $("apiKey").value = "%s";
  $("databaseURL").value = "%s";
  $("authorized").checked = true;
  await run();
  const find = (n) => n.className === "risk" ? n : n.kids.map(find).find(Boolean);
  console.log(find($("results")).textContent.toLowerCase());
})();
"""


def _web_risk(project: FakeProject) -> str:
    """Run the page's own inline script under Node and return its overall rating."""

    class Bridge(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            reply = project(
                httpx.Request(call["method"], call["url"], content=call["body"])
            )
            self.send_response(reply.status_code)
            self.end_headers()
            self.wfile.write(reply.content)

        def log_message(self, *_args) -> None:
            pass

    page = PAGE.read_text(encoding="utf-8")
    script = page.split("<script>")[1].split("</script>")[0]
    with HTTPServer(("127.0.0.1", 0), Bridge) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/"
            done = subprocess.run(
                [str(NODE), "-"],
                input=_BROWSER % url + script + _RUN % (KEY, RTDB),
                capture_output=True,
                encoding="utf-8",
                timeout=60,
            )
        finally:
            server.shutdown()
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
@pytest.mark.parametrize(
    ("state", "risk"),
    [
        ({}, "low"),
        ({"firestore": "open"}, "high"),
        ({"firestore": "absent"}, "low"),
        ({"storage": ("get",)}, "high"),
        ({"storage": ("list",)}, "high"),
        ({"rtdb": "open"}, "high"),
        ({"email": True}, "high"),
        ({"anonymous": True}, "low"),  # needs --active to confirm
        ({"key_live": False}, "low"),
        ({"key_live": False, "storage": ("get",)}, "high"),
    ],
    ids=str,
)
def test_web_port_agrees_with_the_cli(assess, state, risk) -> None:
    project = FakeProject(**state)
    assert _web_risk(project) == risk
    assert project.created == 0
    assert assess(FakeProject(**state)).overall_risk.value == risk
