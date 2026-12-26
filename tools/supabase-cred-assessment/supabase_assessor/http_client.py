"""A thin, logged, retrying async HTTP client used by every phase.

Responsibilities:
    * Attach the Supabase ``apikey`` and ``Authorization`` headers.
    * Log every single request and response (method, URL, status, timing).
    * Retry transient network/5xx failures with exponential backoff.
    * Never raise on HTTP status codes — callers inspect the response and map
      it to an :class:`~supabase_assessor.models.AccessResult` themselves.
"""

from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass
from typing import Any

import httpx

from .logging_config import get_logger

# Statuses that are worth retrying — transient server/network conditions only.
_RETRYABLE_STATUSES: frozenset[int] = frozenset({429, 500, 502, 503, 504})


@dataclass(slots=True)
class Response:
    """A minimal, normalised view of an HTTP response.

    We deliberately avoid leaking the raw ``httpx.Response`` object around the
    codebase so each phase only depends on a small, stable surface.
    """

    status_code: int
    headers: dict[str, str]
    text: str
    ok: bool

    def json(self) -> Any:
        """Best-effort JSON decode; returns ``None`` when the body is not JSON."""
        import json

        try:
            return json.loads(self.text)
        except (ValueError, TypeError):
            return None


class SupabaseHTTPClient:
    """Async HTTP client wrapper scoped to a single Supabase project."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 20.0,
        max_retries: int = 3,
    ) -> None:
        # Normalise the base URL (strip trailing slash for consistent joins).
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._max_retries = max_retries
        # (method, url without query) -> the request as a curl command.
        self.curls: dict[tuple[str, str], str] = {}
        self._log = get_logger()
        # Supabase expects the key in BOTH the apikey header and as a Bearer
        # token; PostgREST/GoTrue/Storage each read from one or the other.
        self._default_headers = {
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "supabase-credential-assessor/1.0 (authorized-assessment)",
        }
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            # We validate TLS using the system/agent CA bundle; never disable.
        )

    async def __aenter__(self) -> "SupabaseHTTPClient":
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying connection pool."""
        await self._client.aclose()

    def url(self, path: str) -> str:
        """Join a path fragment onto the project base URL."""
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return f"{self._base_url}/{path.lstrip('/')}"

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        content: bytes | None = None,
        auth: bool = True,
    ) -> Response:
        """Issue a single logged, retrying HTTP request.

        Args:
            method: HTTP verb.
            path: Path fragment or absolute URL.
            headers: Extra headers merged over the defaults.
            params: Query-string parameters.
            json_body: Optional JSON request body.
            content: Optional raw byte body (used for storage uploads).
            auth: When ``False`` the Supabase auth headers are omitted (used to
                distinguish "endpoint exists but rejects anon" cases).

        Returns:
            A normalised :class:`Response`. Never raises on HTTP status codes;
            only unrecoverable network errors surface as an ``httpx`` exception
            after retries are exhausted.
        """
        full_url = self.url(path)
        merged_headers: dict[str, str] = {}
        if auth:
            merged_headers.update(self._default_headers)
        else:
            merged_headers["User-Agent"] = self._default_headers["User-Agent"]
        if headers:
            merged_headers.update(headers)

        self.curls[method, full_url] = _as_curl(
            self._client.build_request(
                method, full_url, params=params, json=json_body, content=content
            ),
            headers or {},
            auth=auth,
        )

        last_exc: Exception | None = None
        for attempt in range(1, self._max_retries + 1):
            try:
                self._log.debug(
                    "HTTP %s %s (attempt %d/%d)",
                    method,
                    full_url,
                    attempt,
                    self._max_retries,
                )
                raw = await self._client.request(
                    method,
                    full_url,
                    headers=merged_headers,
                    params=params,
                    json=json_body,
                    content=content,
                )
                response = Response(
                    status_code=raw.status_code,
                    headers={k.lower(): v for k, v in raw.headers.items()},
                    text=raw.text,
                    ok=raw.is_success,
                )
                self._log.info(
                    "HTTP %s %s -> %d", method, full_url, response.status_code
                )
                # Retry only transient server-side statuses.
                if (
                    response.status_code in _RETRYABLE_STATUSES
                    and attempt < self._max_retries
                ):
                    backoff = 2 ** (attempt - 1)
                    self._log.warning(
                        "Retryable status %d; backing off %ds",
                        response.status_code,
                        backoff,
                    )
                    await asyncio.sleep(backoff)
                    continue
                return response
            except (httpx.TransportError, httpx.HTTPError) as exc:
                # Network-level failure — retry with exponential backoff.
                last_exc = exc
                backoff = 2 ** (attempt - 1)
                self._log.warning(
                    "Request error on %s %s: %s (retry in %ds)",
                    method,
                    full_url,
                    exc,
                    backoff,
                )
                if attempt < self._max_retries:
                    await asyncio.sleep(backoff)
                    continue
        # Exhausted retries — re-raise the last network error for the caller.
        assert last_exc is not None
        raise last_exc


def _as_curl(request: httpx.Request, headers: dict[str, str], *, auth: bool) -> str:
    """Render ``request`` as a shell command, with $SUPABASE_KEY for the key.

    Everything else is quoted by ``shlex``: relation and column names come from the
    target, and this is meant to be pasted into a terminal.
    """
    parts = ["curl", "-i"]
    if request.method != "GET":
        parts += ["-X", request.method]
    if "Content-Type" in request.headers:
        headers = {"Content-Type": request.headers["Content-Type"], **headers}
    for name, value in headers.items():
        parts += ["-H", f"{name}: {value}"]
    if request.content:
        parts += ["--data-raw", request.content.decode()]
    command = shlex.join([*parts, str(request.url)])
    if auth:
        command += (
            ' -H "apikey: $SUPABASE_KEY" -H "Authorization: Bearer $SUPABASE_KEY"'
        )
    return command
