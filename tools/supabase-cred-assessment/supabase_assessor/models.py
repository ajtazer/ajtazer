"""Typed data models shared across every assessment phase.

These models are intentionally plain ``dataclasses`` (no external validation
dependency) so the tool stays lightweight and easy to audit. Everything that
is written to disk as JSON is derived from these structures, which keeps the
evidence output stable and predictable.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AccessResult(str, Enum):
    """Normalised outcome for a single access probe.

    Using an enum (rather than free-form strings) guarantees that every phase
    reports results with the same vocabulary, which makes the privilege matrix
    and the reports consistent.
    """

    SUCCESS = "success"  # The operation was permitted.
    PERMISSION_DENIED = "denied"  # Auth reached the resource but RLS/role blocked it.
    NOT_FOUND = "not_found"  # The resource/endpoint does not exist.
    UNAUTHORIZED = "unauthorized"  # The credential itself was rejected (401).
    INCONCLUSIVE = "inconclusive"  # Reached and not denied, but the probe cannot
    # prove the capability (a 0-row no-op write that 2xx-es on the bare GRANT, or
    # an RPC confirmed present but deliberately not executed).
    UNKNOWN = "unknown"  # Outcome indeterminate (e.g. still 429 after retries).
    ERROR = "error"  # A network/parse/unexpected error occurred.
    SKIPPED = "skipped"  # Probe intentionally not run (e.g. needs --active).
    NOT_TESTED = "not_tested"  # Placeholder for matrix cells never probed.


class Severity(str, Enum):
    """Risk severity vocabulary used by the executive summary."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ProbeRecord:
    """A single HTTP probe and its normalised outcome.

    Every request the tool makes produces one of these so the final report can
    show a complete, auditable trail of exactly what was touched and how the
    server responded.
    """

    phase: str  # Which phase issued the probe.
    label: str  # Human-readable description.
    method: str  # HTTP verb used.
    url: str  # Fully-qualified URL probed.
    result: AccessResult  # Normalised outcome.
    status_code: int | None = None  # Raw HTTP status, if any.
    detail: str | None = None  # Short human-readable detail.
    error: str | None = None  # Error string if the probe failed.
    curl: str | None = None  # The same request, with $SUPABASE_KEY for the key.
    # A small, bounded response sample. We never store full table dumps here.
    sample: Any | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass
class JWTAnalysis:
    """Result of decoding and inspecting the Supabase key (Phase 1)."""

    is_jwt: bool = False  # Was the key a decodable JWT?
    valid_structure: bool = False  # Did it have 3 base64url segments?
    header: dict[str, Any] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    role: str | None = None
    issuer: str | None = None
    audience: str | None = None
    subject: str | None = None
    issued_at: str | None = None
    expires_at: str | None = None
    is_expired: bool | None = None
    project_ref: str | None = None
    custom_claims: dict[str, Any] = field(default_factory=dict)
    key_kind: str = "unknown"  # anon / service_role / publishable / secret / unknown
    notes: list[str] = field(default_factory=list)


@dataclass
class ProjectInfo:
    """Discovery metadata about the project itself (Phase 2)."""

    supabase_url: str = ""
    project_ref: str | None = None
    region: str | None = None
    rest_api_version: str | None = None
    reachable: bool = False
    server_headers: dict[str, str] = field(default_factory=dict)
    server_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ResourcePermissions:
    """The privilege matrix row for a single discovered resource (Phase 7).

    Each cell is an :class:`AccessResult`. Cells default to ``NOT_TESTED`` so
    the matrix truthfully distinguishes "we checked and it was denied" from
    "we never checked".
    """

    name: str
    kind: str = "table"  # table / view / rpc / bucket / function / endpoint
    select: AccessResult = AccessResult.NOT_TESTED
    # Whether the SELECT probe actually returned a row. A 2xx with an empty body
    # is the secure RLS default (0 rows) and must NOT be read as "data exposed".
    select_row_present: bool = False
    insert: AccessResult = AccessResult.NOT_TESTED
    update: AccessResult = AccessResult.NOT_TESTED
    delete: AccessResult = AccessResult.NOT_TESTED
    execute_rpc: AccessResult = AccessResult.NOT_TESTED
    storage_read: AccessResult = AccessResult.NOT_TESTED
    storage_write: AccessResult = AccessResult.NOT_TESTED
    storage_delete: AccessResult = AccessResult.NOT_TESTED
    functions_invoke: AccessResult = AccessResult.NOT_TESTED
    realtime_access: AccessResult = AccessResult.NOT_TESTED


@dataclass
class Finding:
    """A single security finding for the technical report (Phase 8)."""

    title: str
    severity: Severity
    description: str
    affected: list[str] = field(default_factory=list)
    recommendation: str = ""
    # The requests that demonstrate it: {"curl": ..., "observed": ...}.
    repro: list[dict[str, str]] = field(default_factory=list)


@dataclass
class Attribution:
    """Non-sensitive identifiers that help owners trace the key (Phase 9)."""

    project_ref: str | None = None
    issuer: str | None = None
    jwt_claims: dict[str, Any] = field(default_factory=dict)
    schema_names: list[str] = field(default_factory=list)
    service_names: list[str] = field(default_factory=list)
    bucket_names: list[str] = field(default_factory=list)
    edge_function_names: list[str] = field(default_factory=list)
    response_headers: dict[str, str] = field(default_factory=dict)
    api_identifiers: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Assessment:
    """The complete assessment result — the single source of truth for reports."""

    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    finished_at: str | None = None
    tool_version: str = "1.0.0"
    supabase_url: str = ""
    # Only a redacted fingerprint of the key is ever stored, never the raw key.
    key_fingerprint: str = ""
    # The operator's statement of authorization: target, method, confirmed_at.
    authorization: dict[str, str] | None = None

    jwt: JWTAnalysis = field(default_factory=JWTAnalysis)
    project: ProjectInfo = field(default_factory=ProjectInfo)
    probes: list[ProbeRecord] = field(default_factory=list)
    resources: list[ResourcePermissions] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    attribution: Attribution = field(default_factory=Attribution)
    overall_risk: Severity = Severity.INFO

    # Discovery caches used across phases.
    schemas: list[str] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)
    views: list[str] = field(default_factory=list)
    materialized_views: list[str] = field(default_factory=list)
    rpc_functions: list[str] = field(default_factory=list)
    buckets: list[dict[str, Any]] = field(default_factory=list)
    edge_functions: list[str] = field(default_factory=list)

    def add_probe(self, probe: ProbeRecord) -> ProbeRecord:
        """Append a probe to the audit trail and return it for convenience."""
        self.probes.append(probe)
        return probe

    def to_dict(self) -> dict[str, Any]:
        """Serialise the whole assessment to a JSON-friendly dictionary."""
        return _to_jsonable(self)


def _to_jsonable(obj: Any) -> Any:
    """Recursively convert dataclasses/enums into JSON-serialisable values."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(v) for v in obj]
    return obj
