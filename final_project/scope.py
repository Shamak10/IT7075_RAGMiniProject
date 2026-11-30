"""The ONE scope allowlist for the whole project (both partners' tools import it).

Every scanner calls `require_url(...)` or `require_host_port(...)` on its first
line. Anything that is not explicitly listed here is refused BEFORE a socket is
opened. The check fails closed: a target we cannot parse, an unknown host name,
a port that is not listed, or a redirect that leaves the lab all raise
`ScopeError`.

Partner A: add the service-side lab here (for example the Metasploitable
host-only address, or 127.0.0.1 with the service ports a Docker image publishes).
Do not add anything you do not own.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

# host -> set of allowed TCP ports. Hosts are literal IP addresses only, so no
# DNS answer can ever widen the scope.
ALLOWED_TARGETS: dict[str, set[int]] = {
    # Partner B (web side): Docker containers published to localhost only
    #   docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
    #   docker run -d --name dvwa --platform linux/amd64 -p 127.0.0.1:8080:80 vulnerables/web-dvwa
    "127.0.0.1": {3000, 8080},
    # Partner A (service side): add the lab here, e.g.
    # "192.168.56.101": {21, 22, 23, 25, 80, 139, 445, 3306, 5432},
}

# Names we accept as an alias of an allowed IP, without asking DNS.
HOST_ALIASES = {"localhost": "127.0.0.1"}

WEB_LAB = {
    "juice-shop": "http://127.0.0.1:3000",
    "dvwa": "http://127.0.0.1:8080",
}


class ScopeError(PermissionError):
    """Raised when a target is not on the allowlist. Nothing was contacted."""


def _normalize_host(host: str | None) -> str:
    if not host:
        raise ScopeError("Refused: no host in target")
    host = host.strip().lower().rstrip(".")
    host = HOST_ALIASES.get(host, host)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        raise ScopeError(f"Refused: '{host}' is not a literal lab IP address "
                         f"(allowed: {describe()})") from None


def require_host_port(host: str, port: int) -> tuple[str, int]:
    """Return (ip, port) if the pair is in scope, else raise ScopeError."""
    ip = _normalize_host(host)
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ScopeError(f"Refused: bad port {port!r}") from None
    if ip not in ALLOWED_TARGETS:
        raise ScopeError(f"Refused: {ip} is outside the lab allowlist ({describe()})")
    if port not in ALLOWED_TARGETS[ip]:
        raise ScopeError(f"Refused: {ip}:{port} is not an allowed port ({describe()})")
    return ip, port


def require_url(url: str) -> str:
    """Return a normalized http(s) URL if it is in scope, else raise ScopeError."""
    if not isinstance(url, str) or not url.strip():
        raise ScopeError("Refused: empty target")
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https"):
        raise ScopeError(f"Refused: scheme '{parts.scheme}' (only http/https lab URLs)")
    if parts.username or parts.password:
        raise ScopeError("Refused: credentials in URL")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise ScopeError("Refused: unparseable port") from None
    ip, port = require_host_port(parts.hostname, port)
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme}://{ip}:{port}{path}{query}"


def is_in_scope(target: str) -> bool:
    try:
        if "://" in target:
            require_url(target)
            return True
        return _normalize_host(target) in ALLOWED_TARGETS
    except ScopeError:
        return False


def describe() -> str:
    return ", ".join(f"{h}:{sorted(p)}" for h, p in ALLOWED_TARGETS.items())
