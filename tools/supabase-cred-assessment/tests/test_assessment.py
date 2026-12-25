"""End-to-end tests: the whole assessment against an in-memory Supabase project.

The same ``FakeProject`` is put in front of the CLI and of the browser port, so the
two implementations cannot drift apart. No network, no real project.
"""

from __future__ import annotations

import asyncio
import base64
import json
import shutil
import subprocess
import threading
from dataclasses import dataclass
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

from supabase_assessor.cli import app
from supabase_assessor.orchestrator import run_assessment

URL = "https://abcdefghijklmnop.supabase.co"
OPENAPI = {
    "paths": {
        "/": {},
        "/widgets": {"get": {}, "post": {}, "patch": {}, "delete": {}},
        "/rpc/do_thing": {"post": {}},
    },
    "definitions": {"widgets": {"properties": {"id": {}, "secret_col": {}}}},
}
_RealAsyncClient = httpx.AsyncClient


def make_key(role: str) -> str:
    def part(claims: dict) -> str:
        raw = json.dumps(claims).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    claims = {"role": role, "iss": "supabase", "exp": 9999999999}
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.signature"


@dataclass
class FakeProject:
    """What one key can see. Rows and objects hidden by RLS come back as ``[]``."""

    rows: int = 0
    objects: int = 0
    public_bucket: bool = False
    uploads: bool = False
    role: str = "anon"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        if path == "/rest/v1/":
            return httpx.Response(200, json=OPENAPI)
        if path == "/rest/v1/widgets":
            if method == "GET":
                return httpx.Response(
                    200, json=[{"id": 1, "secret_col": 2}][: self.rows]
                )
            # Zero-row writes succeed on the table GRANT alone, whatever RLS says.
            return httpx.Response(201 if method == "POST" else 204)
        if path == "/storage/v1/bucket":
            bucket = {"id": "docs", "name": "docs", "public": self.public_bucket}
            return httpx.Response(200, json=[bucket])
        if path == "/storage/v1/object/list/docs":
            return httpx.Response(200, json=[{"name": "a.txt"}][: self.objects])
        if path.startswith("/storage/v1/object/docs/"):
            return httpx.Response(200 if self.uploads else 403, json={})
        if path == "/auth/v1/settings":
            return httpx.Response(200, json={"external": {"email": True}})
        if path == "/auth/v1/admin/users":
            return httpx.Response(200 if self.role == "service_role" else 401, json={})
        if path.startswith("/auth/v1/"):
            return httpx.Response(400, json={"msg": "validation"})
        return httpx.Response(404, json={})


@pytest.fixture
def assess(monkeypatch, tmp_path):
    def run(project: FakeProject, **flags):
        client = partial(_RealAsyncClient, transport=httpx.MockTransport(project))
        monkeypatch.setattr(httpx, "AsyncClient", client)
        return asyncio.run(
            run_assessment(
                supabase_url=URL,
                supabase_key=make_key(project.role),
                out_dir=tmp_path,
                console=Console(quiet=True),
                **flags,
            )
        )

    return run


# --- Authorization gate ----------------------------------------------------- #
@pytest.fixture
def cli(monkeypatch, tmp_path):
    """Run the real CLI against a locked-down project; returns (result, requests, report)."""

    def run(*args: str, typed: str = ""):
        requests: list[httpx.Request] = []
        project = FakeProject()

        def record(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return project(request)

        client = partial(_RealAsyncClient, transport=httpx.MockTransport(record))
        monkeypatch.setattr(httpx, "AsyncClient", client)
        argv = ["-u", URL, "-k", make_key("anon"), "-o", str(tmp_path), *args]
        result = CliRunner().invoke(app, argv, input=typed)
        report = tmp_path / "raw.json"
        return result, requests, json.loads(report.read_text()) if requests else None

    return run


@pytest.mark.parametrize("typed", ["", "\n", "y\n", "other.supabase.co\n"])
def test_nothing_is_sent_without_authorization(cli, typed) -> None:
    result, requests, _report = cli(typed=typed)
    assert result.exit_code != 0
    assert requests == []


@pytest.mark.parametrize(
    ("args", "typed", "method"),
    [
        (["--i-am-authorized"], "", "flag"),
        ([], "abcdefghijklmnop.supabase.co\n", "typed target"),
    ],
)
def test_authorization_is_recorded_in_the_report(cli, args, typed, method) -> None:
    result, requests, report = cli(*args, typed=typed)
    assert result.exit_code == 0, result.output
    assert requests
    assert report["authorization"]["method"] == method
    assert report["authorization"]["target"] == "abcdefghijklmnop.supabase.co"


# --- Browser port ----------------------------------------------------------- #
NODE = shutil.which("node")
PAGE = Path(__file__).parents[1] / "web" / "index.html"

# Just enough DOM for the page to run, and a fetch() that asks the FakeProject.
_BROWSER = """
const make = () => ({style: {}, value: "", checked: false, addEventListener() {},
  classList: {add() {}, remove() {}}});
const nodes = {};
globalThis.document = {createElement: make, getElementById: (id) => (nodes[id] ??= make())};
const realFetch = fetch;
globalThis.fetch = (url, o = {}) => realFetch("%s", {method: "POST",
  body: JSON.stringify({url, method: o.method || "GET", body: o.body || ""})});
"""
_RUN = """
(async () => {
  $("url").value = "%s"; $("key").value = "%s"; $("writeProbes").checked = %s;
  await runAll({preventDefault() {}});
  console.log(A.risk);
})();
"""


def _web_risk(project: FakeProject, write_probes: bool) -> str:
    """Run the page's own inline script under Node and return its overall rating."""

    class Bridge(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            reply = project(httpx.Request(call["method"], call["url"]))
            self.send_response(reply.status_code)
            self.end_headers()
            self.wfile.write(reply.content)

        def log_message(self, *_args) -> None:
            pass

    page = PAGE.read_text(encoding="utf-8")
    script = page.split("<script>")[1].split("</script>")[0]
    form = (URL, make_key(project.role), json.dumps(write_probes))
    with HTTPServer(("127.0.0.1", 0), Bridge) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/"
            done = subprocess.run(
                [str(NODE), "-"],
                input=_BROWSER % url + script + _RUN % form,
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
    ("state", "write_probes", "risk"),
    [
        ({}, False, "medium"),  # RLS on, nothing visible: the secure default
        ({}, True, "medium"),  # zero-row writes prove nothing
        ({"rows": 1}, False, "high"),
        ({"objects": 1}, False, "medium"),
        ({"public_bucket": True}, False, "medium"),
        ({"uploads": True}, True, "high"),
        ({"role": "service_role"}, False, "critical"),
    ],
    ids=str,
)
def test_web_port_agrees_with_the_cli(assess, state, write_probes, risk) -> None:
    project = FakeProject(**state)
    assert _web_risk(project, write_probes) == risk
    assert assess(project, write_probes=write_probes).overall_risk.value == risk
