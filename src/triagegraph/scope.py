"""Target allowlist and SSRF guard.

The scope guard is enforced in code, at the tool layer. It never trusts a prompt,
a scanner result, or a redirect target. Rules:

* only http/https schemes;
* no userinfo (``user@host``) and no control characters;
* host must be in ``ALLOWED_HOSTS`` (comma-separated, default localhost/juiceshop/dvwa);
* port must be in ``ALLOWED_PORTS`` when configured (defaults to common lab/dev ports);
* IP literals in link-local, metadata, unspecified, multicast or reserved ranges are refused;
* optionally resolve the hostname and refuse any answer pointing at a blocked IP.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

DEFAULT_HOSTS = ("localhost", "juiceshop", "dvwa")
DEFAULT_PORTS = frozenset({80, 443, 3000, 3300, 8000, 8080, 8800})

# Cloud metadata endpoints that are not necessarily marked link-local by ipaddress.
METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata",
        "fd00:ec2::254",
    }
)


class ScopeError(ValueError):
    """Raised when a target, redirect or tool argument escapes the allowlist."""


def _clean_host(host: str | None) -> str:
    if not host:
        return ""
    return host.strip().strip("[]").rstrip(".").lower()


def _blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Loopback is allowed only for hosts explicitly present in ALLOWED_HOSTS; the
    # allowlist check happens before resolution. Everything link-local/metadata is not.
    if ip.is_loopback:
        return False
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return True
    # IPv4-mapped IPv6 addresses: unwrap and re-check.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _blocked_ip(ip.ipv4_mapped)
    return False


def parse_hosts(raw: str | Iterable[str] | None) -> frozenset[str]:
    if raw is None:
        values: Iterable[str] = os.getenv("ALLOWED_HOSTS", ",".join(DEFAULT_HOSTS)).split(",")
    elif isinstance(raw, str):
        values = raw.split(",")
    else:
        values = raw
    hosts = {_clean_host(item) for item in values if item and item.strip()}
    if not hosts:
        hosts = set(DEFAULT_HOSTS)
    return frozenset(hosts)


def parse_ports(raw: str | Iterable[int] | None) -> frozenset[int]:
    if raw is None:
        env = os.getenv("ALLOWED_PORTS")
        if not env:
            return DEFAULT_PORTS
        raw = env
    if isinstance(raw, str):
        items: Iterable[object] = [part for part in raw.split(",") if part.strip()]
    else:
        items = raw
    ports: set[int] = set()
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        try:
            port = int(text)
        except ValueError as exc:
            raise ScopeError(f"invalid port in scope configuration: {text!r}") from exc
        if not 1 <= port <= 65535:
            raise ScopeError(f"port out of range: {port}")
        ports.add(port)
    return frozenset(ports)


@dataclass(frozen=True)
class Scope:
    hosts: frozenset[str] = field(default_factory=lambda: parse_hosts(None))
    ports: frozenset[int] = field(default_factory=lambda: parse_ports(None))

    @classmethod
    def from_env(cls) -> Scope:
        return cls(hosts=parse_hosts(None), ports=parse_ports(None))

    @classmethod
    def from_values(cls, hosts: str | Iterable[str], ports: str | Iterable[int] | None = None):
        return cls(hosts=parse_hosts(hosts), ports=parse_ports(ports))

    def check(self, url: str, *, resolve_dns: bool = False, resolver=None) -> str:
        """Validate a URL against the allowlist and return it normalized."""
        if not isinstance(url, str) or not url.strip():
            raise ScopeError("target URL is empty")
        if any(ord(ch) < 32 or ch.isspace() for ch in url.strip()):
            raise ScopeError("target URL contains whitespace or control characters")
        if "\\" in url:
            raise ScopeError("backslashes are not allowed in target URLs")
        try:
            parts = urlsplit(url.strip())
        except ValueError as exc:
            raise ScopeError(f"invalid URL: {exc}") from exc
        if parts.scheme.lower() not in {"http", "https"}:
            raise ScopeError(f"scheme not allowed: {parts.scheme or '(none)'}")
        if "@" in parts.netloc or parts.username is not None or parts.password is not None:
            raise ScopeError("userinfo is not allowed in target URLs")
        host = _clean_host(parts.hostname)
        if not host:
            raise ScopeError("target URL has no host")
        if host in METADATA_HOSTS:
            raise ScopeError(f"metadata host is blocked: {host}")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeError(f"invalid port: {exc}") from exc
        effective_port = (
            port if port is not None else (443 if parts.scheme.lower() == "https" else 80)
        )
        if not effective_port:
            raise ScopeError("target URL has no port")
        if host not in self.hosts:
            raise ScopeError(f"host not in allowlist: {host}")
        if self.ports and effective_port not in self.ports:
            raise ScopeError(f"port not allowed: {effective_port}")

        blocked = self._blocked_ip_literal(host)
        if blocked:
            raise ScopeError(f"address is blocked: {host}")

        if resolve_dns and not self._is_ip(host):
            self._check_resolution(host, resolver=resolver)
        return url.strip()

    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _blocked_ip_literal(self, host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return _blocked_ip(ip)

    def _check_resolution(self, host: str, *, resolver: Callable | None = None) -> None:
        resolver = resolver or socket.getaddrinfo
        try:
            infos = resolver(host, None)
        except OSError as exc:
            raise ScopeError(f"cannot resolve host {host}: {exc}") from exc
        if not infos:
            raise ScopeError(f"host {host} resolved to no addresses")
        for info in infos:
            sockaddr = info[4]
            address = sockaddr[0]
            try:
                ip = ipaddress.ip_address(str(address).split("%", 1)[0])
            except ValueError as exc:
                raise ScopeError(f"unexpected resolved address for {host}: {address}") from exc
            if _blocked_ip(ip):
                raise ScopeError(f"host {host} resolves to blocked address {address}")

    def is_allowed(self, url: str, *, resolve_dns: bool = False) -> bool:
        try:
            self.check(url, resolve_dns=resolve_dns)
        except ScopeError:
            return False
        return True

    def check_redirect(self, current_url: str, location: str, *, resolver=None) -> str:
        """Resolve a Location header and validate the destination (still in scope)."""
        if not location:
            raise ScopeError("empty redirect location")
        destination = urljoin(current_url, location)
        return self.check(destination, resolve_dns=True, resolver=resolver)

    def check_many(self, urls: Sequence[str], *, resolve_dns: bool = False) -> list[str]:
        return [self.check(url, resolve_dns=resolve_dns) for url in urls]
