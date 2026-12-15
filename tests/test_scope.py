import pytest

from triagegraph.scope import Scope, ScopeError, parse_hosts, parse_ports


def make_scope() -> Scope:
    return Scope.from_values("localhost,juiceshop,dvwa", "80,443,3000,3300,8000,8800")


def test_accepts_in_scope_http_and_https():
    scope = make_scope()
    assert scope.check("http://localhost:3300") == "http://localhost:3300"
    assert scope.check("https://localhost/") == "https://localhost/"
    assert scope.is_allowed("http://juiceshop:3000/api")


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://localhost/",
        "javascript:alert(1)",
        "http://user@localhost:3300/",
        "http://user:pass@localhost:3300/",
        "http://evil.example:3000/",
        "http://localhost:22/",
        "not-a-url",
        "",
        "http://localhost:3300/a b",
        "http://localhost:3300\\@evil.example/",
    ],
)
def test_rejects_hostile_urls(url):
    with pytest.raises(ScopeError):
        make_scope().check(url)


def test_metadata_and_link_local_are_blocked_even_if_allowlisted():
    scope = Scope.from_values("169.254.169.254,metadata.google.internal,localhost")
    with pytest.raises(ScopeError, match="blocked|not allowed|metadata"):
        scope.check("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(ScopeError):
        scope.check("http://metadata.google.internal/")
    with pytest.raises(ScopeError):
        scope.check("http://[fe80::1]:8000/")
    with pytest.raises(ScopeError):
        scope.check("http://0.0.0.0:8000/")


def test_dns_resolution_blocks_rebinding_to_metadata():
    scope = make_scope()

    def resolver(host, port):
        return [(2, 1, 6, "", ("169.254.169.254", 0))]

    with pytest.raises(ScopeError, match="blocked address"):
        scope.check("http://localhost:3300/", resolve_dns=True, resolver=resolver)


def test_redirect_off_scope_is_rejected():
    scope = make_scope()
    with pytest.raises(ScopeError):
        scope.check_redirect("http://localhost:3300/start", "http://evil.example/steal")
    with pytest.raises(ScopeError):
        scope.check_redirect("http://localhost:3300/start", "file:///etc/passwd")
    assert scope.is_allowed(
        scope.check_redirect("http://localhost:3300/start", "/next"),
    )


def test_config_parsing_from_values_and_env(monkeypatch):
    assert parse_hosts(" localhost, Juiceshop ,,") == frozenset({"localhost", "juiceshop"})
    assert parse_ports("3300, 8800") == frozenset({3300, 8800})
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost")
    monkeypatch.setenv("ALLOWED_PORTS", "8000")
    scope = Scope.from_env()
    assert scope.hosts == frozenset({"localhost"})
    assert scope.ports == frozenset({8000})
    assert not scope.is_allowed("http://localhost:3300/")
    assert scope.is_allowed("http://localhost:8000/")
