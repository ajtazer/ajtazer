"""Offline unit tests for the shared response classifier."""

from __future__ import annotations

import pytest

from supabase_assessor.classify import classify_response
from supabase_assessor.http_client import Response
from supabase_assessor.models import AccessResult


def _resp(code: int) -> Response:
    return Response(status_code=code, headers={}, text="", ok=200 <= code < 300)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (200, AccessResult.SUCCESS),
        (201, AccessResult.SUCCESS),
        (401, AccessResult.UNAUTHORIZED),
        (403, AccessResult.PERMISSION_DENIED),
        (404, AccessResult.NOT_FOUND),
        (406, AccessResult.SUCCESS),
        (409, AccessResult.PERMISSION_DENIED),
        (429, AccessResult.UNKNOWN),
        (500, AccessResult.ERROR),
    ],
)
def test_classification(code: int, expected: AccessResult) -> None:
    result, _detail = classify_response(_resp(code))
    assert result is expected
