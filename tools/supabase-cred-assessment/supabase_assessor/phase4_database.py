"""Phase 4 — Database Enumeration.

Metadata discovery is driven by the PostgREST OpenAPI document served at the
REST root. That document lists every relation and RPC the API exposes for the
configured schema, so we can inventory the surface **without** querying
``information_schema`` or dumping any data.

Safety model:
    * SELECT is probed with ``LIMIT 1`` only, and only one row is ever fetched.
    * INSERT / UPDATE / DELETE are **off by default**. When the operator passes
      ``--write-probes`` we use provably non-modifying techniques:
        - INSERT: POST an empty array ``[]`` (inserts zero rows).
        - UPDATE: PATCH filtered by an impossible value (matches zero rows).
        - DELETE: DELETE filtered by an impossible value (matches zero rows).
    * RPC functions are inventoried from the spec but never executed unless
      ``--write-probes`` is set, and even then only with a deliberately invalid
      argument signature that cannot run the function body.
"""

from __future__ import annotations

import uuid
from typing import Any

from .classify import classify_response
from .http_client import SupabaseHTTPClient
from .models import (
    AccessResult,
    Assessment,
    ProbeRecord,
    ResourcePermissions,
)

# A value that will not match any real primary key, used for no-op write probes.
_IMPOSSIBLE = f"assess-{uuid.uuid4().hex}"


async def fetch_openapi(
    client: SupabaseHTTPClient, assessment: Assessment
) -> dict[str, Any] | None:
    """Fetch and record the PostgREST OpenAPI document (metadata surface)."""
    probe = ProbeRecord(
        phase="database",
        label="Fetch PostgREST OpenAPI (metadata)",
        method="GET",
        url=client.url("rest/v1/"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request("GET", "rest/v1/")
        result, detail = classify_response(response)
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        spec = response.json()
        if isinstance(spec, dict):
            # Record a compact metadata summary, never the full spec body.
            probe.sample = {
                "paths": len(spec.get("paths", {})),
                "definitions": len(spec.get("definitions", {})),
            }
            assessment.add_probe(probe)
            return spec
        probe.detail = "REST root did not return an OpenAPI document"
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)
    return None


def _parse_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Split the OpenAPI paths into tables, views (heuristic), and RPCs.

    Heuristic: PostgREST exposes writable relations (tables) with POST/PATCH/
    DELETE methods, while views are typically GET-only. This is not perfect
    (a view with INSTEAD OF triggers can be writable) so results are labelled
    as heuristic in the report.
    """
    tables: list[str] = []
    views: list[str] = []
    rpcs: list[str] = []
    columns: dict[str, list[str]] = {}

    for path, methods in spec.get("paths", {}).items():
        name = path.lstrip("/")
        if not name or name == "/":
            continue
        if name.startswith("rpc/"):
            rpcs.append(name[len("rpc/") :])
            continue
        verbs = {m.lower() for m in methods} if isinstance(methods, dict) else set()
        if {"post", "patch", "delete"} & verbs:
            tables.append(name)
        else:
            views.append(name)

    for defn_name, defn in spec.get("definitions", {}).items():
        props = defn.get("properties", {}) if isinstance(defn, dict) else {}
        columns[defn_name] = list(props.keys())

    return {
        "tables": sorted(tables),
        "views": sorted(views),
        "rpcs": sorted(rpcs),
        "columns": columns,
    }


async def enumerate_database(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    *,
    write_probes: bool,
    progress_cb=None,
) -> None:
    """Run full database enumeration, populating the assessment in place.

    Args:
        client: Shared HTTP client.
        assessment: Accumulator to populate.
        write_probes: Enable non-destructive INSERT/UPDATE/DELETE probes.
        progress_cb: Optional callable invoked once per relation for progress.
    """
    spec = await fetch_openapi(client, assessment)
    if spec is None:
        # Metadata surface unavailable (locked-down PostgREST); nothing to do.
        return

    parsed = _parse_spec(spec)
    assessment.tables = parsed["tables"]
    assessment.views = parsed["views"]
    assessment.rpc_functions = parsed["rpcs"]
    # PostgREST only exposes configured schemas; default is public. Record it.
    schema = _detect_schema(assessment)
    assessment.schemas = [schema]
    # Materialized views are not distinguishable via OpenAPI alone.
    assessment.materialized_views = []

    columns: dict[str, list[str]] = parsed["columns"]

    # Probe each relation for the permitted CRUD operations.
    for relation in parsed["tables"] + parsed["views"]:
        perms = ResourcePermissions(
            name=relation,
            kind="table" if relation in parsed["tables"] else "view",
        )
        await _probe_select(client, assessment, perms)
        if write_probes and relation in parsed["tables"]:
            cols = columns.get(relation, [])
            await _probe_insert(client, assessment, perms)
            await _probe_update(client, assessment, perms, cols)
            await _probe_delete(client, assessment, perms, cols)
        assessment.resources.append(perms)
        if progress_cb:
            progress_cb()

    # Inventory RPC functions (existence/permission only, no execution).
    for fn in parsed["rpcs"]:
        perms = ResourcePermissions(name=fn, kind="rpc")
        if write_probes:
            await _probe_rpc(client, assessment, perms)
        else:
            perms.execute_rpc = AccessResult.SKIPPED
        assessment.resources.append(perms)
        if progress_cb:
            progress_cb()


def _detect_schema(assessment: Assessment) -> str:
    """Determine the exposed schema from earlier discovery headers."""
    profile = assessment.project.server_headers.get("content-profile")
    return profile or "public"


async def _probe_select(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
) -> None:
    """Attempt ``SELECT * LIMIT 1`` on a relation (at most one row fetched)."""
    probe = ProbeRecord(
        phase="database",
        label=f"SELECT one row from {perms.name}",
        method="GET",
        url=client.url(f"rest/v1/{perms.name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "GET",
            f"rest/v1/{perms.name}",
            params={"limit": "1", "select": "*"},
        )
        result, detail = classify_response(response)
        perms.select = result
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        if result is AccessResult.SUCCESS:
            body = response.json()
            # Record ONLY whether a row exists and its column names — never the
            # values, to avoid retrieving unnecessary user data. Only a non-empty
            # list is exposed data: [] is the secure RLS default, and a dict is a
            # PostgREST error object (406).
            perms.select_row_present = isinstance(body, list) and bool(body)
            probe.sample = {"row_present": perms.select_row_present}
            probe.detail += (
                ", row returned" if perms.select_row_present else ", no rows"
            )
            if perms.select_row_present and isinstance(body[0], dict):
                probe.sample["columns"] = sorted(body[0].keys())
        elif response.status_code >= 400:
            probe.error = response.text[:200] or None
    except Exception as exc:  # noqa: BLE001
        perms.select = AccessResult.ERROR
        probe.error = str(exc)
    assessment.add_probe(probe)


async def _probe_insert(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
) -> None:
    """Non-destructive INSERT probe: POST an empty array (inserts zero rows)."""
    probe = ProbeRecord(
        phase="database",
        label=f"INSERT permission probe on {perms.name} (empty array, 0 rows)",
        method="POST",
        url=client.url(f"rest/v1/{perms.name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "POST",
            f"rest/v1/{perms.name}",
            headers={"Prefer": "return=minimal"},
            json_body=[],  # Empty array => zero rows inserted.
        )
        result, detail = classify_response(response)
        # A 0-row INSERT ([]) returns 2xx on the bare table-level GRANT even when
        # RLS would block every real row, so a success here does NOT prove write
        # access. Record it as inconclusive; only a denial (401/403) is decisive.
        if result is AccessResult.SUCCESS:
            result = AccessResult.INCONCLUSIVE
            detail = f"{detail} — 0-row no-op, write not demonstrated"
        perms.insert = result
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = f"{detail} (empty-array, non-modifying)"
    except Exception as exc:  # noqa: BLE001
        perms.insert = AccessResult.ERROR
        probe.error = str(exc)
    assessment.add_probe(probe)


async def _probe_update(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
    columns: list[str],
) -> None:
    """Non-destructive UPDATE probe: PATCH filtered to match zero rows."""
    if not columns:
        perms.update = AccessResult.SKIPPED
        return
    col = columns[0]
    probe = ProbeRecord(
        phase="database",
        label=f"UPDATE permission probe on {perms.name} (0-row filter)",
        method="PATCH",
        url=client.url(f"rest/v1/{perms.name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "PATCH",
            f"rest/v1/{perms.name}",
            headers={"Prefer": "return=minimal"},
            params={col: f"eq.{_IMPOSSIBLE}"},  # Matches nothing.
            json_body={col: _IMPOSSIBLE},  # No-op on zero matched rows.
        )
        result, detail = classify_response(response)
        # An impossible-filter PATCH matches zero rows and 2xx-es on the bare
        # GRANT regardless of RLS, so a success is not write proof.
        if result is AccessResult.SUCCESS:
            result = AccessResult.INCONCLUSIVE
            detail = f"{detail} — 0-row no-op, write not demonstrated"
        perms.update = result
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = f"{detail} (impossible-filter, 0 rows)"
    except Exception as exc:  # noqa: BLE001
        perms.update = AccessResult.ERROR
        probe.error = str(exc)
    assessment.add_probe(probe)


async def _probe_delete(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
    columns: list[str],
) -> None:
    """Non-destructive DELETE probe: DELETE filtered to match zero rows."""
    if not columns:
        perms.delete = AccessResult.SKIPPED
        return
    col = columns[0]
    probe = ProbeRecord(
        phase="database",
        label=f"DELETE permission probe on {perms.name} (0-row filter)",
        method="DELETE",
        url=client.url(f"rest/v1/{perms.name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "DELETE",
            f"rest/v1/{perms.name}",
            headers={"Prefer": "return=minimal"},
            params={col: f"eq.{_IMPOSSIBLE}"},  # Matches nothing => 0 deleted.
        )
        result, detail = classify_response(response)
        # An impossible-filter DELETE matches zero rows and 2xx-es on the bare
        # GRANT regardless of RLS, so a success is not write proof.
        if result is AccessResult.SUCCESS:
            result = AccessResult.INCONCLUSIVE
            detail = f"{detail} — 0-row no-op, write not demonstrated"
        perms.delete = result
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = f"{detail} (impossible-filter, 0 rows)"
    except Exception as exc:  # noqa: BLE001
        perms.delete = AccessResult.ERROR
        probe.error = str(exc)
    assessment.add_probe(probe)


async def _probe_rpc(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
) -> None:
    """Probe an RPC's existence/permission WITHOUT executing its body.

    We POST a deliberately invalid argument name. PostgREST resolves the
    function signature *before* execution, so an unknown-argument request:
      * 404 "Could not find function ..." => exists but signature mismatch
        (i.e. reachable/authorized, body never ran)
      * 401/403                           => permission denied
      * 400                               => exists, argument validation failed
    """
    probe = ProbeRecord(
        phase="database",
        label=f"RPC reachability probe {perms.name} (invalid-arg, non-executing)",
        method="POST",
        url=client.url(f"rest/v1/rpc/{perms.name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "POST",
            f"rest/v1/rpc/{perms.name}",
            json_body={"__assess_probe_invalid_arg__": True},
        )
        code = response.status_code
        if code in (400, 404):
            # The function exists (PostgREST resolved its signature) but we
            # deliberately did not execute it, so execute permission is NOT
            # demonstrated — "present", not "allowed".
            perms.execute_rpc = AccessResult.INCONCLUSIVE
            probe.result = AccessResult.INCONCLUSIVE
            probe.detail = f"HTTP {code} function present (not executed)"
        else:
            result, detail = classify_response(response)
            perms.execute_rpc = result
            probe.result = result
            probe.detail = detail
        probe.status_code = code
    except Exception as exc:  # noqa: BLE001
        perms.execute_rpc = AccessResult.ERROR
        probe.error = str(exc)
    assessment.add_probe(probe)
