"""Pydantic data models for input configuration and assessment results.

Two families of models live here:

* ``FirebaseConfig`` — the (sanitized) credential/configuration provided by the
  operator. It also knows how to derive sensible default endpoints (auth domain,
  storage bucket, database URL) from a project id when they are not supplied.
* ``*Finding`` / ``AssessmentResult`` — the structured output of each assessment
  phase, which is later rendered into report artifacts.

All models use pydantic v2 so that input is validated early and output can be
serialized to JSON deterministically.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


# --------------------------------------------------------------------------- #
# Access verdicts — a small controlled vocabulary reused across every phase so
# the final report is consistent.
# --------------------------------------------------------------------------- #
class AccessState(str, Enum):
    """Normalized outcome of a single access probe."""

    ACCESSIBLE = "accessible"  # resource returned data without auth
    DENIED = "denied"  # explicitly rejected by security rules
    NOT_FOUND = "not_found"  # reachable but the resource does not exist
    AUTH_REQUIRED = "auth_required"  # endpoint demands authentication
    NOT_ENABLED = "not_enabled"  # service is not enabled for the project
    UNKNOWN = "unknown"  # could not be determined safely
    SKIPPED = "skipped"  # probe intentionally not run (safe default)
    ERROR = "error"  # transport/parse error during probe


class RiskLevel(str, Enum):
    """Overall / per-service risk rating."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# --------------------------------------------------------------------------- #
# Input configuration
# --------------------------------------------------------------------------- #
class FirebaseConfig(BaseModel):
    """Normalized representation of an exposed Firebase configuration.

    Only the ``project_id`` and ``api_key`` are strictly required; everything
    else is optional and, where possible, derived from the project id following
    Firebase's well-known naming conventions.
    """

    project_id: str = Field(..., description="Firebase / GCP project id.")
    api_key: str = Field(..., description="Exposed Firebase Web API key.")
    app_id: Optional[str] = Field(default=None, description="Firebase App ID.")
    auth_domain: Optional[str] = Field(default=None)
    storage_bucket: Optional[str] = Field(default=None)
    messaging_sender_id: Optional[str] = Field(default=None)
    database_url: Optional[str] = Field(default=None)
    measurement_id: Optional[str] = Field(
        default=None, description="Analytics measurement id (metadata only)."
    )

    @field_validator("project_id")
    @classmethod
    def _validate_project_id(cls, value: str) -> str:
        value = value.strip()
        # GCP project ids are 6-30 chars, lowercase letters, digits and hyphens.
        if not re.fullmatch(r"[a-z][a-z0-9-]{4,29}", value):
            raise ValueError(
                "project_id does not look like a valid GCP project id "
                "(expected 6-30 chars: lowercase letters, digits, hyphens)."
            )
        return value

    @field_validator("api_key")
    @classmethod
    def _validate_api_key(cls, value: str) -> str:
        value = value.strip()
        # Google API keys are conventionally 39 chars beginning with "AIza".
        if not value.startswith("AIza"):
            raise ValueError(
                "api_key does not look like a Google API key (should start with 'AIza')."
            )
        return value

    @model_validator(mode="after")
    def _derive_defaults(self) -> "FirebaseConfig":
        """Fill in conventional endpoints when the operator did not supply them."""
        if not self.auth_domain:
            self.auth_domain = f"{self.project_id}.firebaseapp.com"
        if not self.storage_bucket:
            # Firebase historically used <project>.appspot.com; newer projects use
            # <project>.firebasestorage.app. We keep the appspot default and let the
            # storage phase probe both variants.
            self.storage_bucket = f"{self.project_id}.appspot.com"
        return self

    # -- helpers ----------------------------------------------------------- #
    @classmethod
    def from_firebase_config_object(cls, raw: dict[str, Any]) -> "FirebaseConfig":
        """Build from a raw ``firebaseConfig`` JSON object (as pasted from the SDK).

        Accepts the camelCase keys used by the Firebase Web SDK, e.g.::

            {
              "apiKey": "...",
              "authDomain": "proj.firebaseapp.com",
              "projectId": "proj",
              "storageBucket": "proj.appspot.com",
              "messagingSenderId": "...",
              "appId": "...",
              "databaseURL": "https://proj.firebaseio.com",
              "measurementId": "G-XXXX"
            }
        """
        mapping = {
            "projectId": "project_id",
            "apiKey": "api_key",
            "appId": "app_id",
            "authDomain": "auth_domain",
            "storageBucket": "storage_bucket",
            "messagingSenderId": "messaging_sender_id",
            "databaseURL": "database_url",
            "measurementId": "measurement_id",
        }
        normalized = {mapping[k]: v for k, v in raw.items() if k in mapping and v}
        return cls(**normalized)

    def sanitized(self) -> dict[str, Any]:
        """Return a dict of non-secret attribution identifiers (safe to store/share).

        The API key is intentionally masked — the report is meant to help the
        product team *locate* the project, not to re-leak the credential.
        """
        return {
            "project_id": self.project_id,
            "api_key": mask_secret(self.api_key),
            "app_id": self.app_id,
            "auth_domain": self.auth_domain,
            "storage_bucket": self.storage_bucket,
            "messaging_sender_id": self.messaging_sender_id,
            "database_url": self.database_url,
            "measurement_id": self.measurement_id,
        }


# --------------------------------------------------------------------------- #
# Result models
# --------------------------------------------------------------------------- #
class Evidence(BaseModel):
    """A single sanitized request/response observation."""

    phase: str
    description: str
    method: str
    url: str
    status_code: Optional[int] = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_excerpt: Optional[str] = None
    note: Optional[str] = None
    curl: Optional[str] = None  # the same request, with $FIREBASE_API_KEY for the key
    proves: Optional[str] = None  # the report finding this request demonstrates
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class PhaseResult(BaseModel):
    """Structured output of one assessment phase."""

    name: str
    title: str
    findings: dict[str, Any] = Field(default_factory=dict)
    states: dict[str, AccessState] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


class AssessmentResult(BaseModel):
    """Top-level container for the entire assessment run."""

    tool_version: str
    started_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    finished_at: Optional[str] = None
    active_mode: bool = False
    storage_write_mode: bool = False
    authorization: Optional[dict[str, str]] = None  # target, method, confirmed_at

    config: dict[str, Any] = Field(default_factory=dict)  # sanitized config
    phases: dict[str, PhaseResult] = Field(default_factory=dict)
    evidence: list[Evidence] = Field(default_factory=list)

    privilege_matrix: dict[str, dict[str, str]] = Field(default_factory=dict)
    attribution: dict[str, Any] = Field(default_factory=dict)

    overall_risk: RiskLevel = RiskLevel.INFO
    affected_services: list[str] = Field(default_factory=list)
    executive_summary: str = ""
    mitigations: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Utilities
# --------------------------------------------------------------------------- #
def mask_secret(secret: Optional[str], keep: int = 6) -> str:
    """Mask a secret string, keeping the first/last few characters for correlation."""
    if not secret:
        return ""
    if len(secret) <= keep * 2:
        return secret[0] + "…" + secret[-1]
    return f"{secret[:keep]}…{secret[-4:]}"
