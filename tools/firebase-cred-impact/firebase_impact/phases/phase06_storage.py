"""Phase 6 — Cloud Storage Assessment.

Determines bucket accessibility and read/list/upload/delete posture. Both the
legacy ``<project>.appspot.com`` and the newer ``<project>.firebasestorage.app``
bucket names are probed for reachability.

Safety properties:

* Object *listing* is attempted with ``maxResults=1`` — enough to learn whether
  listing is public, without enumerating the bucket.
* Upload/delete are **only** attempted when ``--storage-write`` is set. The probe
  uploads a single, uniquely-named temporary object and deletes it immediately.
"""

from __future__ import annotations

import secrets

from ..classify import READABLE_404, classify
from ..context import PhaseContext
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase06_storage"
PHASE_TITLE = "Cloud Storage Assessment"

_FB_STORAGE = "https://firebasestorage.googleapis.com/v0/b"


async def run(ctx: PhaseContext) -> PhaseResult:
    """Assess Cloud Storage accessibility and permissions."""
    logger.info(
        "Phase 6: assessing Cloud Storage (storage_write=%s)", ctx.storage_write
    )
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    bucket = await _resolve_bucket(ctx)
    if bucket is None:
        result.states["accessible"] = AccessState.NOT_FOUND
        result.findings["accessible"] = False
        result.notes.append(
            "No reachable storage bucket found (tried appspot.com and firebasestorage.app)."
        )
        return result

    result.findings["resolved_bucket"] = bucket
    result.states["accessible"] = AccessState.ACCESSIBLE

    # -- Public object listing -------------------------------------------- #
    listing = await ctx.client.get(
        f"{_FB_STORAGE}/{bucket}/o",
        params={"maxResults": 1},
        phase=PHASE_NAME,
        description="Storage object listing probe (maxResults=1)",
    )
    list_state = classify(listing.status_code)
    result.states["list"] = list_state
    result.findings["public_listing"] = list_state.value
    if list_state is AccessState.ACCESSIBLE:
        listing.proves(
            "Cloud Storage: public listing",
            "The bucket listed its objects without credentials.",
        )
        result.notes.append("Bucket permits UNAUTHENTICATED object listing.")

    # -- Read posture ------------------------------------------------------ #
    # Requesting metadata for a random, near-certainly-nonexistent object lets us
    # distinguish "public read (404 not-found)" from "denied (403)".
    probe_obj = f"impact_assessment_probe_{secrets.token_hex(6)}.txt"
    read = await ctx.client.get(
        f"{_FB_STORAGE}/{bucket}/o/{probe_obj}",
        phase=PHASE_NAME,
        description="Storage read-permission probe (nonexistent object metadata)",
    )
    # The probed object is near-certainly absent and the bucket is already known
    # to exist, so a 404 here means the read itself was permitted (public read);
    # a genuine denial surfaces as a 403.
    read_state = classify(read.status_code, missing_is_accessible=True)
    result.states["read"] = read_state
    result.findings["public_read"] = read_state.value
    if read_state is AccessState.ACCESSIBLE:
        read.proves("Cloud Storage: public object read", READABLE_404)
        result.notes.append("Bucket permits UNAUTHENTICATED object read (public read).")

    # -- Upload / delete (guarded) ---------------------------------------- #
    if not ctx.storage_write:
        result.states["upload"] = AccessState.SKIPPED
        result.states["delete"] = AccessState.SKIPPED
        result.findings["upload"] = "skipped (requires --storage-write)"
        result.findings["delete"] = "skipped (requires --storage-write)"
        result.notes.append(
            "Upload/delete tests skipped — pass --storage-write to probe them safely."
        )
    else:
        upload_state, delete_state = await _probe_upload_delete(ctx, bucket, probe_obj)
        result.states["upload"] = upload_state
        result.states["delete"] = delete_state
        result.findings["upload"] = upload_state.value
        result.findings["delete"] = delete_state.value

    return result


async def _resolve_bucket(ctx: PhaseContext) -> str | None:
    """Return the first reachable bucket name, trying both naming conventions."""
    candidates = []
    if ctx.config.storage_bucket:
        candidates.append(ctx.config.storage_bucket)
    candidates.append(f"{ctx.config.project_id}.appspot.com")
    candidates.append(f"{ctx.config.project_id}.firebasestorage.app")

    seen: set[str] = set()
    for bucket in candidates:
        if bucket in seen:
            continue
        seen.add(bucket)
        resp = await ctx.client.get(
            f"{_FB_STORAGE}/{bucket}/o",
            params={"maxResults": 1},
            phase=PHASE_NAME,
            description=f"Bucket reachability probe: {bucket}",
        )
        # 200/401/403 all mean the bucket exists; only 404 means "wrong name".
        if resp.status_code in (200, 401, 403):
            return bucket
    return None


async def _probe_upload_delete(
    ctx: PhaseContext, bucket: str, obj: str
) -> tuple[AccessState, AccessState]:
    """Upload a single disposable object, then delete it. Only with --storage-write."""
    upload_url = f"{_FB_STORAGE}/{bucket}/o"
    content = b"authorized security assessment probe - safe to delete"
    up = await ctx.client.post(
        upload_url,
        params={"name": obj},
        content=content,
        headers={"Content-Type": "text/plain"},
        phase=PHASE_NAME,
        description="ACTIVE storage upload probe (disposable object)",
    )
    upload_state = classify(up.status_code)

    delete_state = AccessState.SKIPPED
    if up.ok:
        up.proves(
            "Cloud Storage: public upload",
            "The object was stored, then deleted. Re-running this uploads it again.",
        )
        # Clean up whatever we created, and simultaneously learn delete posture.
        dele = await ctx.client.request(
            "DELETE",
            f"{_FB_STORAGE}/{bucket}/o/{obj}",
            phase=PHASE_NAME,
            description="ACTIVE storage delete probe / cleanup of uploaded object",
        )
        delete_state = classify(dele.status_code)
        if dele.ok:
            dele.proves(
                "Cloud Storage: public delete",
                "The object uploaded above was deleted without credentials.",
            )
        logger.info(
            "Storage upload probe succeeded; cleanup delete => %s", delete_state.value
        )
    return upload_state, delete_state
