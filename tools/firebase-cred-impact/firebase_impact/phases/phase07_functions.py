"""Phase 7 — Cloud Functions Assessment.

Identifies *publicly discoverable* HTTPS Cloud Functions and characterizes each
one's method/auth posture. This phase does **not** fuzz or brute-force endpoints:
it only inspects function names that the operator supplies (via ``--function``)
or that were surfaced by earlier phases. If no candidates are known, it records
that no functions were discovered rather than guessing names.
"""

from __future__ import annotations

from ..context import PhaseContext
from ..logging_setup import get_logger
from ..models import AccessState, PhaseResult

logger = get_logger()

PHASE_NAME = "phase07_functions"
PHASE_TITLE = "Cloud Functions Assessment"

# Common GCP regions for constructing the canonical *.cloudfunctions.net host.
# We only build a URL per (known-name, region); we never invent names.
_DEFAULT_REGIONS = ["us-central1"]


async def run(
    ctx: PhaseContext,
    function_names: list[str] | None = None,
    regions: list[str] | None = None,
) -> PhaseResult:
    """Assess supplied/discovered HTTPS functions without brute-forcing."""
    logger.info("Phase 7: assessing Cloud Functions")
    result = PhaseResult(name=PHASE_NAME, title=PHASE_TITLE)

    names = sorted(set(function_names or []))
    regions = regions or _DEFAULT_REGIONS
    if not names:
        result.findings["functions"] = []
        result.notes.append(
            "No function names supplied or discovered. Cloud Functions were not "
            "brute-forced; provide --function NAME to assess specific endpoints."
        )
        return result

    functions: list[dict] = []
    for name in names:
        for region in regions:
            url = f"https://{region}-{ctx.config.project_id}.cloudfunctions.net/{name}"
            entry = await _probe_function(ctx, name, region, url)
            functions.append(entry)

    result.findings["functions"] = functions
    accessible = [f for f in functions if f["state"] == AccessState.ACCESSIBLE.value]
    result.notes.append(
        f"Assessed {len(functions)} endpoint(s); {len(accessible)} responded publicly."
    )
    return result


async def _probe_function(ctx: PhaseContext, name: str, region: str, url: str) -> dict:
    """Single benign GET to characterize a function's auth/method posture."""
    resp = await ctx.client.get(
        url,
        phase=PHASE_NAME,
        description=f"Cloud Function probe: {name} ({region})",
    )
    status = resp.status_code
    if status in (401, 403):
        state = AccessState.AUTH_REQUIRED
        auth_required = True
    elif status is None:
        state = AccessState.ERROR
        auth_required = None
    elif status == 404:
        state = AccessState.NOT_FOUND
        auth_required = None
    else:
        # 2xx/3xx/4xx (other than auth) means the function is publicly invokable.
        state = AccessState.ACCESSIBLE
        auth_required = False
        resp.proves(
            f"Cloud Functions: public endpoint {name} ({region})",
            "The function answered without asking for credentials.",
        )

    allow = ""
    if resp.response is not None:
        allow = resp.response.headers.get("allow", "")

    return {
        "name": name,
        "region": region,
        "endpoint": url,
        "response_code": status,
        "http_methods": allow or "unknown (GET probed)",
        "authentication_required": auth_required,
        "state": state.value,
    }
