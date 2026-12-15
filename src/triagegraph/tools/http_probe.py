"""Scope-checked HTTP probe used for soft-404 baselines and targeted checks.

Fixed method/headers, bounded redirects, bounded body size. Every URL (including
redirect destinations) is validated by the same scope allowlist before any request.
"""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, Field

from triagegraph.scope import Scope, ScopeError
from triagegraph.triage.filters import Baseline

FIXED_HEADERS = {
    "User-Agent": "TriageGraph-Probe/0.1",
    "Accept": "text/html,application/json;q=0.9,*/*;q=0.1",
}
ALLOWED_METHODS = frozenset({"GET", "HEAD"})


class ProbeResult(BaseModel):
    status: int
    final_url: str
    body_hash: str
    body_length: int
    headers: dict[str, str] = Field(default_factory=dict)
    redirects: list[str] = Field(default_factory=list)
    body_snippet: str = ""

    def to_baseline(self) -> Baseline:
        return Baseline(status=self.status, length=self.body_length, body_hash=self.body_hash)

    @property
    def length(self) -> int:
        return self.body_length


def probe_http(
    url: str,
    scope: Scope | None = None,
    *,
    method: str = "GET",
    timeout: float = 5.0,
    max_redirects: int = 3,
    max_bytes: int = 200_000,
    snippet_chars: int = 400,
    resolve_dns: bool = True,
    client: httpx.Client | None = None,
) -> ProbeResult:
    """Fetch one URL (and in-scope redirects), refusing anything outside the allowlist."""
    scope = scope or Scope.from_env()
    method = method.upper()
    if method not in ALLOWED_METHODS:
        raise ScopeError(f"method not allowed: {method}")
    if max_bytes <= 0:
        raise ScopeError("max_bytes must be positive")
    current = scope.check(url, resolve_dns=resolve_dns)

    owns_client = client is None
    if client is None:
        client = httpx.Client(
            follow_redirects=False,
            headers=FIXED_HEADERS,
            timeout=timeout,
        )
    try:
        redirects: list[str] = []
        response = None
        for _ in range(max_redirects + 1):
            response = client.request(
                method,
                current,
                headers=FIXED_HEADERS,
                follow_redirects=False,
                timeout=timeout,
            )
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    break
                if len(redirects) >= max_redirects:
                    raise ScopeError("too many redirects")
                current = scope.check_redirect(current, location)
                redirects.append(current)
                method = "GET"
                continue
            break
        assert response is not None
        raw = response.content or b""
        body = raw[:max_bytes]
        digest = hashlib.sha256(body).hexdigest()
        headers = {
            k.lower(): v
            for k, v in response.headers.items()
            if k.lower() in {"content-type", "location"}
        }
        snippet = ""
        if method != "HEAD":
            snippet = body[:snippet_chars].decode("utf-8", errors="replace")
        return ProbeResult(
            status=response.status_code,
            final_url=current,
            body_hash=digest,
            body_length=len(body),
            headers=headers,
            redirects=redirects,
            body_snippet=snippet,
        )
    finally:
        if owns_client:
            client.close()


def baseline_for(url: str, scope: Scope | None = None, **kwargs) -> Baseline:
    return probe_http(url, scope, **kwargs).to_baseline()


def capture_baselines(
    target: str,
    scope: Scope | None = None,
    *,
    paths: list[str] | None = None,
    **kwargs,
) -> list[Baseline]:
    """Capture catch-all baselines on random nonexistent paths under a target."""
    scope = scope or Scope.from_env()
    parts = urlsplit(scope.check(target))
    base = f"{parts.scheme}://{parts.netloc}"
    candidate_paths = paths or [
        "/triagegraph-baseline-does-not-exist-7f3a",
        "/triagegraph-baseline-does-not-exist-9c1b",
    ]
    baselines: list[Baseline] = []
    for path in candidate_paths:
        try:
            baselines.append(baseline_for(base + path, scope, **kwargs))
        except (httpx.HTTPError, ScopeError):
            continue
    return baselines
