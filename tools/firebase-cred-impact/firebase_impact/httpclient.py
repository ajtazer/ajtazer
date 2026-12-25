"""Asynchronous HTTP client with retry logic and evidence capture.

Wraps ``httpx.AsyncClient`` to provide:

* Bounded exponential-backoff retries for transient transport / 5xx errors.
* Automatic, sanitized evidence collection for every request (so phases don't
  have to remember to record their observations).
* A hard ceiling on how much of a response body is retained, to guarantee the
  tool never downloads or stores bulk data.

The client is deliberately conservative: it never follows an unbounded number of
redirects and it caps concurrency at the caller-supplied limit.
"""

from __future__ import annotations

import asyncio
from typing import Any, Mapping, Optional

import httpx

from .logging_setup import get_logger
from .models import Evidence

logger = get_logger()

# Only a short prefix of any response body is ever retained as evidence. This is
# a structural guarantee that the tool cannot be used to exfiltrate data.
_MAX_BODY_EXCERPT = 800

# Response headers that are useful for fingerprinting / attribution.
_INTERESTING_HEADERS = {
    "server",
    "content-type",
    "x-cloud-trace-context",
    "x-guploader-uploadid",
    "www-authenticate",
    "x-frame-options",
    "cache-control",
    "alt-svc",
    "x-goog-hash",
    "x-goog-generation",
    "vary",
    "date",
}


class HttpResult:
    """Lightweight wrapper around an httpx response plus its recorded evidence."""

    def __init__(self, response: Optional[httpx.Response], error: Optional[str] = None):
        self.response = response
        self.error = error

    @property
    def status_code(self) -> Optional[int]:
        return self.response.status_code if self.response is not None else None

    @property
    def ok(self) -> bool:
        return self.response is not None and self.response.is_success

    def json(self) -> Any:
        """Parse the body as JSON, returning ``None`` on any failure."""
        if self.response is None:
            return None
        try:
            return self.response.json()
        except (ValueError, httpx.DecodingError):
            return None

    def text(self) -> str:
        return self.response.text if self.response is not None else ""


class AsyncHttpClient:
    """Concurrency-limited async HTTP client with retries and evidence capture."""

    def __init__(
        self,
        evidence_sink: list[Evidence],
        *,
        timeout: float = 15.0,
        max_retries: int = 3,
        max_concurrency: int = 8,
        user_agent: str = "firebase-impact-tool/1.0 (+authorized-security-assessment)",
    ) -> None:
        self._evidence = evidence_sink
        self._max_retries = max_retries
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": user_agent},
            limits=httpx.Limits(max_connections=max_concurrency),
        )

    async def __aenter__(self) -> "AsyncHttpClient":
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        phase: str,
        description: str,
        record: bool = True,
        **kwargs: Any,
    ) -> HttpResult:
        """Perform a request with retry + backoff and record sanitized evidence.

        Args:
            method: HTTP verb.
            url: Absolute URL.
            phase: Phase name (for evidence grouping).
            description: Human-readable description of what this probe checks.
            record: When ``True``, append an :class:`Evidence` entry.
            **kwargs: Forwarded to ``httpx.AsyncClient.request`` (json, params...).

        Returns:
            An :class:`HttpResult`. Transport failures are surfaced via ``error``
            rather than raised, so phases can degrade gracefully.
        """
        last_error: Optional[str] = None
        response: Optional[httpx.Response] = None

        async with self._semaphore:
            for attempt in range(1, self._max_retries + 1):
                try:
                    response = await self._client.request(method, url, **kwargs)
                    # Retry only on transient upstream failures.
                    if (
                        response.status_code in (429, 500, 502, 503, 504)
                        and attempt < self._max_retries
                    ):
                        backoff = 2 ** (attempt - 1)
                        logger.debug(
                            "Transient %s from %s; retry %d after %ss",
                            response.status_code,
                            _mask_url(url),
                            attempt,
                            backoff,
                        )
                        await asyncio.sleep(backoff)
                        continue
                    break
                except (httpx.TransportError, httpx.HTTPError) as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    if attempt < self._max_retries:
                        backoff = 2 ** (attempt - 1)
                        logger.debug(
                            "Transport error for %s (%s); retry %d after %ss",
                            _mask_url(url),
                            last_error,
                            attempt,
                            backoff,
                        )
                        await asyncio.sleep(backoff)
                        continue

        result = HttpResult(response, error=last_error)
        if record:
            self._record(method, url, phase, description, result, kwargs)
        return result

    # Convenience verbs ---------------------------------------------------- #
    async def get(self, url: str, **kw: Any) -> HttpResult:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw: Any) -> HttpResult:
        return await self.request("POST", url, **kw)

    async def head(self, url: str, **kw: Any) -> HttpResult:
        return await self.request("HEAD", url, **kw)

    # Evidence ------------------------------------------------------------- #
    def _record(
        self,
        method: str,
        url: str,
        phase: str,
        description: str,
        result: HttpResult,
        kwargs: Mapping[str, Any],
    ) -> None:
        """Append a sanitized :class:`Evidence` record for this request."""
        resp = result.response
        response_headers: dict[str, str] = {}
        excerpt: Optional[str] = None
        if resp is not None:
            response_headers = {
                k: v
                for k, v in resp.headers.items()
                if k.lower() in _INTERESTING_HEADERS
            }
            body = resp.text or ""
            excerpt = body[:_MAX_BODY_EXCERPT]
            if len(body) > _MAX_BODY_EXCERPT:
                excerpt += " …[truncated]"

        # Never echo the api key back in evidence urls.
        safe_url = _mask_url(url)

        self._evidence.append(
            Evidence(
                phase=phase,
                description=description,
                method=method,
                url=safe_url,
                status_code=result.status_code,
                request_headers={
                    "User-Agent": self._client.headers.get("User-Agent", "")
                },
                response_headers=response_headers,
                response_excerpt=excerpt,
                note=result.error,
            )
        )


def _mask_url(url: str) -> str:
    """Redact the ``key=`` query parameter from a URL before it is stored."""
    import re

    return re.sub(r"(key=)AIza[0-9A-Za-z_\-]+", r"\1AIza…[redacted]", url)
