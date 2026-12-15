import hashlib

import httpx
import pytest

from triagegraph.scope import Scope, ScopeError
from triagegraph.tools.http_probe import capture_baselines, probe_http


def make_scope() -> Scope:
    return Scope.from_values("localhost", "80,443,8000,3300")


def make_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_probe_returns_status_hash_and_baseline():
    body = b"<html>hello</html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-type": "text/html"})

    client = make_client(handler)
    try:
        result = probe_http(
            "http://localhost:3300/page",
            make_scope(),
            resolve_dns=False,
            client=client,
        )
    finally:
        client.close()
    assert result.status == 200
    assert result.body_length == len(body)
    assert result.body_hash == hashlib.sha256(body).hexdigest()
    assert "hello" in result.body_snippet
    baseline = result.to_baseline()
    assert (baseline.status, baseline.length, baseline.body_hash) == (
        200,
        len(body),
        result.body_hash,
    )


def test_probe_caps_body_size():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 5000)

    client = make_client(handler)
    try:
        result = probe_http(
            "http://localhost:3300/big",
            make_scope(),
            resolve_dns=False,
            max_bytes=100,
            client=client,
        )
    finally:
        client.close()
    assert result.body_length == 100


def test_probe_follows_in_scope_redirect_and_records_it():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": "/b"})
        return httpx.Response(200, content=b"done")

    client = make_client(handler)
    try:
        result = probe_http(
            "http://localhost:3300/a",
            make_scope(),
            resolve_dns=False,
            client=client,
        )
    finally:
        client.close()
    assert result.status == 200
    assert result.final_url == "http://localhost:3300/b"
    assert result.redirects == ["http://localhost:3300/b"]


def test_probe_refuses_off_scope_redirect():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://evil.example/b"})

    client = make_client(handler)
    try:
        with pytest.raises(ScopeError):
            probe_http(
                "http://localhost:3300/a",
                make_scope(),
                resolve_dns=False,
                client=client,
            )
    finally:
        client.close()


def test_probe_refuses_disallowed_method_and_out_of_scope_initial_url():
    scope = make_scope()
    with pytest.raises(ScopeError):
        probe_http("http://evil.example/", scope, resolve_dns=False)
    with pytest.raises(ScopeError):
        probe_http("http://localhost:3300/", scope, method="POST", resolve_dns=False)


def test_capture_baselines_probes_random_paths():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, content=b"same-catchall")

    client = make_client(handler)
    try:
        baselines = capture_baselines(
            "http://localhost:3300",
            make_scope(),
            resolve_dns=False,
            client=client,
        )
    finally:
        client.close()
    assert len(baselines) == 2
    assert all(b.status == 200 and b.length == len(b"same-catchall") for b in baselines)
    assert all("triagegraph-baseline" in path for path in seen)
