"""Phase 5 — Storage Enumeration.

Inventories storage buckets, classifies them public/private, and tests object
listing. Upload and delete are **optional** and only run when the operator
passes ``--write-probes``; even then the tool creates a single uniquely-named
temporary object and immediately deletes it, and clearly labels the action.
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


async def enumerate_storage(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    *,
    write_probes: bool,
    progress_cb=None,
) -> None:
    """Enumerate buckets and their permitted operations."""
    buckets = await _list_buckets(client, assessment)
    assessment.buckets = buckets

    for bucket in buckets:
        bucket_id = bucket.get("id") or bucket.get("name", "")
        perms = ResourcePermissions(name=bucket_id, kind="bucket")
        # Public/private classification comes straight from the bucket record.
        is_public = bool(bucket.get("public"))
        perms.storage_read = (
            AccessResult.SUCCESS if is_public else AccessResult.NOT_TESTED
        )

        await _probe_list_objects(client, assessment, perms)

        if write_probes:
            await _probe_upload_delete(client, assessment, perms)
        else:
            perms.storage_write = AccessResult.SKIPPED
            perms.storage_delete = AccessResult.SKIPPED

        assessment.resources.append(perms)
        if progress_cb:
            progress_cb()


async def _list_buckets(
    client: SupabaseHTTPClient, assessment: Assessment
) -> list[dict[str, Any]]:
    """List all buckets visible to the credential."""
    probe = ProbeRecord(
        phase="storage",
        label="List storage buckets",
        method="GET",
        url=client.url("storage/v1/bucket"),
        result=AccessResult.ERROR,
    )
    buckets: list[dict[str, Any]] = []
    try:
        response = await client.request("GET", "storage/v1/bucket")
        result, detail = classify_response(response)
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        body = response.json()
        if isinstance(body, list):
            buckets = [b for b in body if isinstance(b, dict)]
            probe.sample = {
                "bucket_count": len(buckets),
                "public": [b.get("id") for b in buckets if b.get("public")],
                "private": [b.get("id") for b in buckets if not b.get("public")],
            }
        elif response.status_code >= 400:
            probe.error = response.text[:200] or None
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)
    return buckets


async def _probe_list_objects(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
) -> None:
    """Attempt to list objects in a bucket (metadata only, limit 1)."""
    probe = ProbeRecord(
        phase="storage",
        label=f"List objects in bucket {perms.name} (limit 1)",
        method="POST",
        url=client.url(f"storage/v1/object/list/{perms.name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "POST",
            f"storage/v1/object/list/{perms.name}",
            json_body={"prefix": "", "limit": 1, "offset": 0},
        )
        result, detail = classify_response(response)
        if result is AccessResult.SUCCESS:
            body = response.json()
            # Record only object count/names, never contents.
            if isinstance(body, list):
                probe.sample = {"object_count": len(body)}
            if not body:
                # RLS hides objects by returning [], just as it does table rows.
                result = AccessResult.INCONCLUSIVE
                detail = f"{detail} — no objects listed, read not demonstrated"
        probe.status_code = response.status_code
        probe.result = result
        probe.detail = detail
        # A public bucket is readable whatever its listing says.
        if perms.storage_read is not AccessResult.SUCCESS:
            perms.storage_read = result
    except Exception as exc:  # noqa: BLE001
        probe.error = str(exc)
    assessment.add_probe(probe)


async def _probe_upload_delete(
    client: SupabaseHTTPClient,
    assessment: Assessment,
    perms: ResourcePermissions,
) -> None:
    """OPTIONAL write validation: upload one temp object, then delete it.

    Only invoked under ``--write-probes``. The object name is namespaced and
    randomised so it cannot collide with real data, and it is removed in the
    same call regardless of the upload outcome.
    """
    object_name = f"_assessment_probe/{uuid.uuid4().hex}.txt"
    payload = b"authorized-security-assessment temporary probe object"

    # --- Upload probe ---
    up = ProbeRecord(
        phase="storage",
        label=f"[OPTIONAL] Upload temp object to {perms.name}",
        method="POST",
        url=client.url(f"storage/v1/object/{perms.name}/{object_name}"),
        result=AccessResult.ERROR,
    )
    uploaded = False
    try:
        response = await client.request(
            "POST",
            f"storage/v1/object/{perms.name}/{object_name}",
            headers={"Content-Type": "text/plain", "x-upsert": "false"},
            content=payload,
        )
        result, detail = classify_response(response)
        perms.storage_write = result
        up.status_code = response.status_code
        up.result = result
        up.detail = f"{detail} (temporary probe object)"
        uploaded = result is AccessResult.SUCCESS
    except Exception as exc:  # noqa: BLE001
        perms.storage_write = AccessResult.ERROR
        up.error = str(exc)
    assessment.add_probe(up)

    # --- Delete probe (cleanup + delete-permission signal) ---
    dele = ProbeRecord(
        phase="storage",
        label=f"[OPTIONAL] Delete temp probe object from {perms.name}",
        method="DELETE",
        url=client.url(f"storage/v1/object/{perms.name}/{object_name}"),
        result=AccessResult.ERROR,
    )
    try:
        response = await client.request(
            "DELETE", f"storage/v1/object/{perms.name}/{object_name}"
        )
        result, detail = classify_response(response)
        perms.storage_delete = result
        dele.status_code = response.status_code
        dele.result = result
        dele.detail = f"{detail} (cleanup of probe object)"
        if uploaded and result is not AccessResult.SUCCESS:
            dele.error = (
                "WARNING: probe object may remain; manual cleanup of "
                f"'{object_name}' recommended."
            )
    except Exception as exc:  # noqa: BLE001
        perms.storage_delete = AccessResult.ERROR
        dele.error = str(exc)
    assessment.add_probe(dele)
