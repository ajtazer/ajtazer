"""Offline tests for the corrected read-access verdicts (regression: I3 / I7).

These drive the Firestore and Storage phases with a tiny in-process fake client
(no network, no real project) to lock in the corrected semantics:

* An OPEN database/bucket — a read probe of a nonexistent doc/object returns 404
  *after* the service is known to exist — must be flagged ACCESSIBLE (public
  read), NOT ranked below a locked project.
* A LOCKED one returns 403 and must be DENIED.
"""

from __future__ import annotations

import asyncio

import pytest

from firebase_impact.classify import classify
from firebase_impact.models import AccessState
from firebase_impact.phases import phase04_firestore, phase06_storage


class _Resp:
    """Minimal stand-in for an HttpResult."""

    def __init__(self, status: int, body: dict | None = None, text: str = ""):
        self.status_code = status
        self._body = body if body is not None else {}
        self._text = text

    def json(self) -> dict:
        return self._body

    def text(self) -> str:
        return self._text

    @property
    def ok(self) -> bool:
        return 200 <= (self.status_code or 0) < 300


class _RouteClient:
    """Fake async client routing every verb to a url->response function."""

    def __init__(self, route):
        self._route = route

    async def get(self, url, **_kw):
        return self._route(url)

    async def post(self, url, **_kw):
        return self._route(url)

    async def request(self, _method, url, **_kw):
        return self._route(url)


class _Cfg:
    project_id = "demo-project"
    api_key = "AIza-not-a-real-key"
    storage_bucket = "demo-project.appspot.com"


class _Ctx:
    def __init__(self, client, *, active: bool = False, storage_write: bool = False):
        self.config = _Cfg()
        self.client = client
        self.console = None
        self.active = active
        self.storage_write = storage_write


# --- Classifier unit cases ------------------------------------------------- #
@pytest.mark.parametrize(
    ("status", "missing_is_accessible", "expected"),
    [
        (200, False, AccessState.ACCESSIBLE),
        (403, False, AccessState.DENIED),
        (404, False, AccessState.NOT_FOUND),  # presence probe: literal not-found
        (404, True, AccessState.ACCESSIBLE),  # read probe after presence: public read
        (401, False, AccessState.AUTH_REQUIRED),
        (None, False, AccessState.ERROR),
    ],
)
def test_classify(status, missing_is_accessible, expected) -> None:
    assert classify(status, missing_is_accessible=missing_is_accessible) is expected


# --- Firestore phase (I3) -------------------------------------------------- #
def test_firestore_open_db_is_flagged_accessible() -> None:
    """Open DB: 404 on a nonexistent doc (presence established) => public read."""
    resp = _Resp(
        404,
        {"error": {"status": "NOT_FOUND", "message": 'Document "x" not found.'}},
    )
    ctx = _Ctx(_RouteClient(lambda _u: resp))
    result = asyncio.run(phase04_firestore.run(ctx))
    assert result.states["enabled"] is AccessState.ACCESSIBLE
    assert result.states["read"] is AccessState.ACCESSIBLE


def test_firestore_locked_db_is_denied() -> None:
    resp = _Resp(
        403,
        {"error": {"status": "PERMISSION_DENIED", "message": "insufficient perms"}},
    )
    ctx = _Ctx(_RouteClient(lambda _u: resp))
    result = asyncio.run(phase04_firestore.run(ctx))
    assert result.states["read"] is AccessState.DENIED


# --- Storage phase (I3) ---------------------------------------------------- #
def test_storage_open_object_read_is_accessible() -> None:
    """Bucket exists (listing 403); object metadata 404 => read permitted."""

    def route(url: str) -> _Resp:
        if "/o/" in url:  # object-metadata read probe
            return _Resp(404, {"error": {"message": "Not Found."}})
        return _Resp(403, {"error": {"message": "Permission denied."}})

    result = asyncio.run(phase06_storage.run(_Ctx(_RouteClient(route))))
    assert result.states["accessible"] is AccessState.ACCESSIBLE
    assert result.states["read"] is AccessState.ACCESSIBLE


def test_storage_locked_object_read_is_denied() -> None:
    result = asyncio.run(phase06_storage.run(_Ctx(_RouteClient(lambda _u: _Resp(403)))))
    assert result.states["read"] is AccessState.DENIED
