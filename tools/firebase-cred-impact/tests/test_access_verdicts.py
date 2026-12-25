"""Unit tests for the shared status-code and error-body classifiers."""

from __future__ import annotations

import pytest

from firebase_impact.classify import classify, error_code
from firebase_impact.models import AccessState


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


_REASON = [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "X"}]


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        ({"message": "prose", "details": _REASON}, "X"),
        ({"message": "API key expired. Please renew the API key."}, "API_KEY_INVALID"),
        ({"message": "WEAK_PASSWORD : too short"}, "WEAK_PASSWORD"),
        ({"message": "OPERATION_NOT_ALLOWED"}, "OPERATION_NOT_ALLOWED"),
        ({"status": "PERMISSION_DENIED"}, "PERMISSION_DENIED"),
        ("Permission denied", None),  # Realtime Database sends a bare string
    ],
)
def test_error_code(error, expected) -> None:
    assert error_code({"error": error}) == expected


def test_error_code_without_a_body() -> None:
    assert error_code(None) is None
