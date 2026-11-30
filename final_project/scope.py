"""The ONE scope allowlist for the whole project (both partners' tools import it).

Every scanner calls `require_url(...)` or `require_service_port(...)` on its first
line. Anything that is not explicitly listed here is refused BEFORE a socket is
opened. The check fails closed: a target we cannot parse, an unknown host name,
a port that is not listed, or a redirect that leaves the lab all raise
`ScopeError`.

Both labs run in Docker on this machine and are published to 127.0.0.1 only.
Each allowed port also has a role (web or service), so each toolkit stays on its
own ports. Do not add anything you do not own.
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
    #
    # Partner A (service side): Metasploitable 2 in Docker (Apple silicon cannot run the VM),
    # every port published to localhost only. Host 22 and 445 are taken by macOS itself, so
    # the container's SSH is published on 2222 and its SMB (445) on 1445; all others keep
    # their real numbers:
    #   docker run -d --name metasploitable --platform linux/amd64 --hostname metasploitable \
    #     -p 127.0.0.1:21:21 -p 127.0.0.1:2222:22 -p 127.0.0.1:23:23 -p 127.0.0.1:25:25 \
    #     -p 127.0.0.1:139:139 -p 127.0.0.1:1445:445 -p 127.0.0.1:1524:1524 \
    #     -p 127.0.0.1:2121:2121 -p 127.0.0.1:3306:3306 -p 127.0.0.1:3632:3632 \
    #     -p 127.0.0.1:5432:5432 -p 127.0.0.1:5900:5900 -p 127.0.0.1:6667:6667 \
    #     tleemcjr/metasploitable2 sh -c "/bin/services.sh && tail -f /dev/null"
    "127.0.0.1": {3000, 8080,
                  21, 23, 25, 139, 1445, 1524, 2121, 2222, 3306, 3632, 5432, 5900, 6667},
}

# What each allowed port IS. Both labs share 127.0.0.1, so the role keeps each toolkit on its
# own ports: an HTTP probe sent to the root shell on 1524 would run "GET" as a shell command.
# Both sets are carved out of ALLOWED_TARGETS above, which stays the one allowlist.
WEB_PORTS: dict[str, set[int]] = {"127.0.0.1": {3000, 8080}}

# Names we accept as an alias of an allowed IP, without asking DNS.
HOST_ALIASES = {"localhost": "127.0.0.1"}

WEB_LAB = {
    "juice-shop": "http://127.0.0.1:3000",
    "dvwa": "http://127.0.0.1:8080",
}

SERVICE_LAB = {"metasploitable": "127.0.0.1"}

# Container port behind each published host port, where they differ (for the report).
PUBLISHED_AS = {("127.0.0.1", 2222): 22, ("127.0.0.1", 1445): 445}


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
    if port not in WEB_PORTS.get(ip, set()):
        raise ScopeError(f"Refused: {ip}:{port} is a lab service port, not a web app "
                         f"(web scanners may reach only {web_describe()})")
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme}://{ip}:{port}{path}{query}"


def require_service_port(host: str, port: int) -> tuple[str, int]:
    """Like require_host_port, for the service scanners: the pair must be allowed AND not one
    of the web ports (those belong to the web scanners)."""
    ip, port = require_host_port(host, port)
    if port in WEB_PORTS.get(ip, set()):
        raise ScopeError(f"Refused: {ip}:{port} is a lab web app; use the web scanners")
    return ip, port


def service_ports(host: str) -> list[int]:
    """The allowed service (non-web) ports of an allowed host, sorted. Raises ScopeError."""
    ip = _normalize_host(host)
    if ip not in ALLOWED_TARGETS:
        raise ScopeError(f"Refused: {ip} is outside the lab allowlist ({describe()})")
    return sorted(ALLOWED_TARGETS[ip] - WEB_PORTS.get(ip, set()))


def web_describe() -> str:
    return ", ".join(f"{h}:{sorted(p)}" for h, p in WEB_PORTS.items())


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
