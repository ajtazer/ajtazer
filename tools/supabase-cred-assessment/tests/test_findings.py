"""Offline tests for the corrected finding/probe semantics (I1, I2, I6).

No network, no real project: analysis is exercised on hand-built assessments,
and the phase-4 probes on a tiny fake client, to lock in that:

* A reachable table that returns ``200 []`` (the secure RLS default) is NOT
  reported as "publicly readable" (I1).
* A 0-row no-op write that 2xx-es is NOT reported as "accepts writes" (I2).
* An RPC merely confirmed present is NOT reported as executable (I6).
"""

from __future__ import annotations

import asyncio

import pytest

from supabase_assessor import phase4_database, phase5_storage
from supabase_assessor.analysis import build_findings
from supabase_assessor.http_client import Response
from supabase_assessor.models import (
    AccessResult,
    Assessment,
    ProbeRecord,
    ResourcePermissions,
    Severity,
)


def _anon_assessment() -> Assessment:
    a = Assessment(supabase_url="https://abcdefghijklmnop.supabase.co")
    a.jwt.key_kind = "anon"
    return a


# --- Analysis layer: readable / writable findings -------------------------- #
def test_rls_empty_table_is_not_high() -> None:
    """A secure RLS table (200 []) must not be flagged HIGH 'publicly readable'."""
    a = _anon_assessment()
    a.resources.append(
        ResourcePermissions(
            name="widgets",
            kind="table",
            select=AccessResult.SUCCESS,
            select_row_present=False,
        )
    )
    build_findings(a)
    titles = [f.title for f in a.findings]
    assert a.overall_risk is Severity.MEDIUM  # anon key only; nothing exposed
    assert not any("readable with this credential" in t for t in titles)
    assert any("reachable but returned no rows" in t for t in titles)


def test_populated_table_is_high() -> None:
    """A table that actually returns a row IS publicly readable => HIGH."""
    a = _anon_assessment()
    a.resources.append(
        ResourcePermissions(
            name="widgets",
            kind="table",
            select=AccessResult.SUCCESS,
            select_row_present=True,
        )
    )
    build_findings(a)
    assert a.overall_risk is Severity.HIGH
    assert any("readable with this credential" in f.title for f in a.findings)


def test_noop_writes_are_not_critical() -> None:
    """INCONCLUSIVE writes (0-row no-ops) must not raise a CRITICAL writable finding."""
    a = _anon_assessment()
    a.resources.append(
        ResourcePermissions(
            name="widgets",
            kind="table",
            select=AccessResult.PERMISSION_DENIED,
            insert=AccessResult.INCONCLUSIVE,
            update=AccessResult.INCONCLUSIVE,
            delete=AccessResult.INCONCLUSIVE,
        )
    )
    build_findings(a)
    assert a.overall_risk is not Severity.CRITICAL
    assert not any("accept writes" in f.title for f in a.findings)


def test_expired_service_key_is_not_critical() -> None:
    """Its role says "full access", but the key gives none."""
    a = Assessment(supabase_url="https://abcdefghijklmnop.supabase.co")
    a.jwt.key_kind = "service_role"
    a.jwt.is_expired = True
    build_findings(a)
    assert [f.title for f in a.findings] == ["Leaked key is expired"]
    assert a.overall_risk is Severity.INFO


def test_expired_key_that_still_works_keeps_its_rating() -> None:
    a = Assessment(supabase_url="https://abcdefghijklmnop.supabase.co")
    a.jwt.key_kind = "service_role"
    a.jwt.is_expired = True
    a.add_probe(ProbeRecord("auth", "x", "GET", "u", AccessResult.SUCCESS, 200))
    build_findings(a)
    assert a.overall_risk is Severity.CRITICAL


# --- Probe layer: how raw responses map onto the matrix cells -------------- #
class _OneShotClient:
    """Fake client returning one canned Response for any request."""

    def __init__(self, response: Response):
        self._response = response

    def url(self, path: str) -> str:
        return f"https://abcdefghijklmnop.supabase.co/{path}"

    async def request(self, *_a, **_k) -> Response:
        return self._response


def _resp(code: int, text: str) -> Response:
    return Response(status_code=code, headers={}, text=text, ok=200 <= code < 300)


def test_probe_select_empty_body_marks_row_absent() -> None:
    perms = ResourcePermissions(name="widgets", kind="table")
    asyncio.run(
        phase4_database._probe_select(
            _OneShotClient(_resp(200, "[]")), Assessment(), perms
        )
    )
    assert perms.select is AccessResult.SUCCESS
    assert perms.select_row_present is False


def test_probe_select_populated_marks_row_present() -> None:
    perms = ResourcePermissions(name="widgets", kind="table")
    asyncio.run(
        phase4_database._probe_select(
            _OneShotClient(_resp(200, '[{"id": 1}]')), Assessment(), perms
        )
    )
    assert perms.select_row_present is True


def test_probe_select_error_body_is_not_a_row() -> None:
    """A 406 is "present" but its JSON body is an error object, not exposed data."""
    body = '{"code": "PGRST106", "message": "schema must be one of: public"}'
    perms = ResourcePermissions(name="widgets", kind="table")
    asyncio.run(
        phase4_database._probe_select(
            _OneShotClient(_resp(406, body)), Assessment(), perms
        )
    )
    assert perms.select_row_present is False


def test_noop_insert_is_inconclusive() -> None:
    perms = ResourcePermissions(name="widgets", kind="table")
    asyncio.run(
        phase4_database._probe_insert(
            _OneShotClient(_resp(201, "")), Assessment(), perms
        )
    )
    assert perms.insert is AccessResult.INCONCLUSIVE


@pytest.mark.parametrize(
    ("body", "expected"),
    [("[]", AccessResult.INCONCLUSIVE), ('[{"name": "a"}]', AccessResult.SUCCESS)],
)
def test_empty_bucket_listing_is_not_read_access(body, expected) -> None:
    """RLS hides storage objects by returning [], exactly as it does table rows."""
    perms = ResourcePermissions(name="docs", kind="bucket")
    asyncio.run(
        phase5_storage._probe_list_objects(
            _OneShotClient(_resp(200, body)), Assessment(), perms
        )
    )
    assert perms.storage_read is expected


def test_rpc_present_is_inconclusive() -> None:
    perms = ResourcePermissions(name="do_thing", kind="rpc")
    asyncio.run(
        phase4_database._probe_rpc(_OneShotClient(_resp(404, "")), Assessment(), perms)
    )
    assert perms.execute_rpc is AccessResult.INCONCLUSIVE
