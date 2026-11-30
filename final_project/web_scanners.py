"""Partner B's web scanning toolkit: recon and enumeration only, no exploits.

Each scanner is a plain Python function (so the notebook can call it directly)
that recon_server.py wraps as an MCP tool. Every scanner checks scope on its
first line, and every single request is checked again (so a redirect, or a path
taken from robots.txt, can never lead outside the lab).

Each function returns a dict:
    {"tool", "target", "metasploit_echo", "raw": [observed evidence lines],
     "findings": [{"type", "title", "evidence", "target", "tool"}]}

`type` is a stable finding-type id (e.g. "missing-csp"). The knowledge base
uses the same ids, which is what lets the notebook measure coverage.
"""
from __future__ import annotations

import re
import secrets
import socket
import urllib.error
import urllib.request
from html import unescape
from urllib.parse import urljoin, urlsplit

from scope import require_url

UA = "it7075-lab-recon/1.0 (authorized lab scan)"
MAX_BODY = 64_000

SECURITY_HEADERS = {
    "Strict-Transport-Security": "missing-hsts",
    "Content-Security-Policy": "missing-csp",
    "X-Frame-Options": "missing-x-frame-options",
    "X-Content-Type-Options": "missing-x-content-type-options",
    "Referrer-Policy": "missing-referrer-policy",
}

# Oldest release lines still maintained upstream (late 2026). Anything below is
# reported as an outdated component. Sources in SOURCES.md.
MIN_SUPPORTED = {
    "apache": (2, 4, 62),   # httpd 2.4.x is the only maintained line; 2.4.62 = mid-2024
    "nginx": (1, 26, 0),    # 1.26 stable (2024) and newer
    "php": (8, 2, 0),       # 8.1 reached end of life on 2025-12-31
}


# --------------------------------------------------------------------------
# HTTP plumbing: no proxies, no automatic redirects, scope checked per request
# --------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _request(url: str, method: str = "GET", headers: dict | None = None,
             timeout: float = 6.0) -> dict:
    url = require_url(url)                 # every single request is scope-checked
    req = urllib.request.Request(url, method=method,
                                 headers={"User-Agent": UA, **(headers or {})})
    try:
        r = _OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:     # 3xx/4xx/5xx still carry evidence
        r = e
    except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
        return {"url": url, "method": method, "status": None, "headers": [], "body": "",
                "error": str(getattr(e, "reason", e))}
    body = r.read(MAX_BODY) if method != "HEAD" else b""
    return {"url": url, "method": method, "status": r.status if hasattr(r, "status") else r.code,
            "headers": list(r.headers.items()), "body": body.decode("utf-8", "replace"),
            "error": ""}


def _request_follow(url: str, max_hops: int = 3, **kw) -> tuple[dict, list[str]]:
    """GET that follows redirects by hand, checking scope on every hop.
    A redirect that leaves the lab raises ScopeError (fail closed)."""
    hops = []
    r = _request(url, **kw)
    while r["status"] in (301, 302, 303, 307, 308) and _h(r, "Location") and len(hops) < max_hops:
        nxt = urljoin(r["url"], _h(r, "Location"))
        hops.append(f"{_line(r)} Location: {_h(r, 'Location')}")
        r = _request(nxt, **kw)               # _request re-checks scope
    return r, hops


def _text(html: str) -> str:
    """Visible text of an HTML page (tags stripped, entities decoded)."""
    t = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", html)
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"[ \t\r\f\v]+", " ", unescape(t).replace("\xa0", " "))


def _h(resp: dict, name: str) -> str | None:
    for k, v in resp["headers"]:
        if k.lower() == name.lower():
            return v
    return None


def _all(resp: dict, name: str) -> list[str]:
    return [v for k, v in resp["headers"] if k.lower() == name.lower()]


def _line(resp: dict, note: str = "") -> str:
    path = urlsplit(resp["url"]).path or "/"
    if resp["status"] is None:
        return f"{resp['method']} {path} -> ERROR {resp['error']}"
    ctype = (_h(resp, "Content-Type") or "").split(";")[0]
    return f"{resp['method']} {path} -> {resp['status']} {ctype} {len(resp['body'])}B {note}".rstrip()


def _finding(tool, target, ftype, title, evidence):
    return {"type": ftype, "title": title, "evidence": evidence, "target": target, "tool": tool}


def _result(tool, target, echo, raw, findings):
    return {"tool": tool, "target": target, "metasploit_echo": echo,
            "raw": raw, "findings": findings}


def _version_tuple(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


# --------------------------------------------------------------------------
# 1. HTTP fingerprint
# --------------------------------------------------------------------------
def http_fingerprint(url: str) -> dict:
    """Identify the web server and technology stack behind an in-scope lab URL
    from one GET: Server, X-Powered-By and similar headers, the HTML <title>,
    and <meta name="generator">. Flags version disclosure and server versions
    below the oldest upstream-maintained release. Use it first on a new web
    target. Echoes Metasploit auxiliary/scanner/http/http_version."""
    url = require_url(url)
    tool = "http_fingerprint"
    r, hops = _request_follow(url)
    raw = hops + [_line(r)] + [f"  {k}: {v}" for k, v in r["headers"]]
    findings = []
    title = re.search(r"<title>(.*?)</title>", r["body"], re.I | re.S)
    if title:
        raw.append(f"  <title>: {title.group(1).strip()[:80]}")
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r["body"], re.I)
    if gen:
        raw.append(f"  <meta generator>: {gen.group(1)}")
        findings.append(_finding(tool, url, "technology-disclosure",
                                 f"Generator meta tag discloses {gen.group(1)}", f"meta generator={gen.group(1)}"))
    server = _h(r, "Server")
    if server and re.search(r"\d", server):
        findings.append(_finding(tool, url, "server-version-disclosure",
                                 f"Server header discloses version: {server}", f"Server: {server}"))
        m = re.match(r"(apache|nginx)/([\d.]+)", server, re.I)
        if m:
            prod, ver = m.group(1).lower(), _version_tuple(m.group(2))
            if ver < MIN_SUPPORTED[prod]:
                ftype = "outdated-apache-httpd" if prod == "apache" else "outdated-nginx"
                findings.append(_finding(tool, url, ftype,
                                         f"Outdated {m.group(1)} {m.group(2)} (oldest maintained: "
                                         f"{'.'.join(map(str, MIN_SUPPORTED[prod]))})", f"Server: {server}"))
    for hdr in ("X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = _h(r, hdr)
        if v:
            findings.append(_finding(tool, url, "technology-disclosure",
                                     f"{hdr} discloses {v}", f"{hdr}: {v}"))
            m = re.match(r"php/([\d.]+)", v, re.I)
            if m and _version_tuple(m.group(1)) < MIN_SUPPORTED["php"]:
                findings.append(_finding(tool, url, "outdated-php",
                                         f"End-of-life PHP {m.group(1)}", f"{hdr}: {v}"))
    if not findings:
        raw.append("  (no version-disclosing headers)")
    return _result(tool, url, "auxiliary/scanner/http/http_version", raw, findings)


# --------------------------------------------------------------------------
# 2. Security header and cookie audit
# --------------------------------------------------------------------------
def security_header_audit(url: str) -> dict:
    """Audit an in-scope lab URL's response for missing browser security headers
    (HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options,
    Referrer-Policy), cleartext HTTP, and session cookies set without the
    HttpOnly or SameSite attributes. One GET. Use it to find configuration
    weaknesses in how the site protects its users' browsers.
    Echoes Metasploit auxiliary/scanner/http/http_header."""
    url = require_url(url)
    tool = "security_header_audit"
    first = _request(url)
    r, hops = _request_follow(url)
    raw = hops + [_line(r)]
    findings = []
    if url.startswith("http://"):
        findings.append(_finding(tool, url, "cleartext-http", "Site served over cleartext HTTP (no TLS)",
                                 f"scheme=http, status {r['status']}"))
    csp = _h(r, "Content-Security-Policy") or ""
    for hdr, ftype in SECURITY_HEADERS.items():
        val = _h(r, hdr)
        raw.append(f"  {hdr}: {val if val is not None else '(absent)'}")
        if val is None:
            if hdr == "X-Frame-Options" and "frame-ancestors" in csp:
                continue
            findings.append(_finding(tool, url, ftype, f"Missing security header: {hdr}",
                                     f"{hdr} absent from {r['status']} response"))
    for cookie in dict.fromkeys(_all(first, "Set-Cookie") + _all(r, "Set-Cookie")):
        name = cookie.split("=", 1)[0].strip()
        attrs = cookie.lower()
        # never carry a session token into the evidence (it would be sent to a model, and a
        # random value made retrieval differ from scan to scan)
        shown = re.sub(r"^([^=]+)=[^;]*", r"\1=<value redacted>", cookie)
        raw.append(f"  Set-Cookie: {shown}")
        if "httponly" not in attrs:
            findings.append(_finding(tool, url, "cookie-missing-httponly",
                                     f"Cookie '{name}' set without HttpOnly", f"Set-Cookie: {shown}"))
        if "samesite" not in attrs:
            findings.append(_finding(tool, url, "cookie-missing-samesite",
                                     f"Cookie '{name}' set without SameSite", f"Set-Cookie: {shown}"))
    # one finding per (type, cookie) is enough; PHP sends PHPSESSID twice
    seen, unique = set(), []
    for f in findings:
        key = (f["type"], f["title"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return _result(tool, url, "auxiliary/scanner/http/http_header", raw, unique)


# --------------------------------------------------------------------------
# 3. HTTP methods and CORS probe
# --------------------------------------------------------------------------
def http_methods_cors_probe(url: str) -> dict:
    """Probe an in-scope lab URL for risky HTTP method and cross-origin settings:
    sends OPTIONS (what methods are advertised), TRACE with a marker header
    (does the server echo requests back, i.e. cross-site tracing), and a GET
    with a foreign Origin header (does CORS allow any origin, or reflect it).
    Use it to check whether other websites can read the site's responses.
    Echoes Metasploit auxiliary/scanner/http/options and .../http/trace."""
    url = require_url(url)
    tool = "http_methods_cors_probe"
    raw, findings = [], []
    opt = _request(url, "OPTIONS")
    allow = _h(opt, "Allow") or ""
    acam = _h(opt, "Access-Control-Allow-Methods") or ""
    raw.append(_line(opt) + f"  Allow={allow or '-'}  Access-Control-Allow-Methods={acam or '-'}")
    risky = sorted({m for m in re.split(r"[,\s]+", f"{allow},{acam}".upper()) if m in {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}})

    marker = "x-lab-marker-" + secrets.token_hex(4)
    tr = _request(url, "TRACE", headers={"X-Lab-Marker": marker})
    echoed = marker in tr["body"]
    raw.append(_line(tr) + f"  marker echoed={echoed}")
    if tr["status"] == 200 and echoed:
        findings.append(_finding(tool, url, "trace-enabled", "TRACE method enabled and echoes requests",
                                 f"TRACE -> 200 and body contains the marker header"))

    evil = "http://evil.example"
    co = _request(url, headers={"Origin": evil})
    acao = _h(co, "Access-Control-Allow-Origin")
    acac = _h(co, "Access-Control-Allow-Credentials")
    raw.append(_line(co) + f"  Origin: {evil} -> Access-Control-Allow-Origin={acao or '-'}"
               f" Allow-Credentials={acac or '-'}")
    if acao in ("*", evil):
        detail = f"Access-Control-Allow-Origin: {acao}"
        if acam:
            detail += f"; preflight allows {acam}"
        findings.append(_finding(tool, url, "cors-wildcard",
                                 f"CORS allows any origin ({'wildcard' if acao == '*' else 'reflected'})",
                                 detail))
    elif risky and allow:
        findings.append(_finding(tool, url, "dangerous-methods",
                                 f"Server advertises {', '.join(risky)}", f"Allow: {allow}"))
    return _result(tool, url, "auxiliary/scanner/http/options + auxiliary/scanner/http/trace",
                   raw, findings)


# --------------------------------------------------------------------------
# 4. Content discovery
# --------------------------------------------------------------------------
WORDLIST = [
    "robots.txt", ".well-known/security.txt", ".git/HEAD", ".env", "backup/", "admin/",
    "config/", "docs/", "uploads/", "includes/", "ftp/", "server-status", "phpinfo.php",
    "setup.php", "install.php", "php.ini", "metrics", "api-docs/", "swagger.json",
]

LISTING_RE = re.compile(r"<title>\s*(Index of|listing directory)\s*([^<]*)</title>", re.I)
BACKUP_RE = re.compile(r"[\w.\-]+\.(?:bak|old|orig|swp|backup|kdbx|sql|zip|tar\.gz)\b", re.I)


def content_discovery(url: str, extra_paths: list[str] | None = None) -> dict:
    """Enumerate common files and directories on an in-scope lab web root with a
    small built-in wordlist plus every Disallow path found in robots.txt.
    Detects soft-404 sites (which answer 200 to everything) with a random
    baseline path, then reports directory listings, exposed backup files,
    sensitive config files, unauthenticated setup/install pages (and the PHP
    version they reveal), metrics endpoints, and API documentation.
    GET only, reads at most 64 KB per page. Echoes Metasploit
    auxiliary/scanner/http/dir_scanner, files_dir, robots_txt and dir_listing."""
    base = require_url(url).rstrip("/") + "/"
    tool = "content_discovery"
    raw, findings = [], []

    # soft-404 baseline: what does a path that cannot exist look like?
    b = _request(urljoin(base, f"no-such-page-{secrets.token_hex(6)}"))
    raw.append("baseline " + _line(b))

    def is_real(r):
        if r["status"] not in (200, 401, 403):
            return False
        same_status = r["status"] == b["status"]
        return not (same_status and abs(len(r["body"]) - len(b["body"])) < 64)

    paths = list(WORDLIST)
    robots = _request(urljoin(base, "robots.txt"))
    if robots["status"] == 200 and "disallow" in robots["body"].lower():
        dis = re.findall(r"(?im)^\s*disallow:\s*(\S+)", robots["body"])
        raw.append(f"robots.txt Disallow entries: {dis}")
        interesting = [d for d in dis if d not in ("/", "")]
        if interesting:
            findings.append(_finding(tool, base, "robots-disclosure",
                                     f"robots.txt advertises hidden paths: {', '.join(interesting)}",
                                     "robots.txt: " + robots["body"].strip().replace("\n", " | ")))
        for d in interesting:
            p = d.lstrip("/")
            for cand in (p, p.rstrip("/") + "/"):
                if cand and cand not in paths:
                    paths.append(cand)
    paths += [p.lstrip("/") for p in (extra_paths or [])]

    seen_dirs = set()
    for p in paths:
        r = _request(urljoin(base, p))
        if not is_real(r):
            continue
        body, ctype = r["body"], (_h(r, "Content-Type") or "")
        note = ""
        lst = LISTING_RE.search(body)
        if lst:
            listing = (lst.group(2).strip() or p).strip("/")
            if listing in seen_dirs:
                continue
            seen_dirs.add(listing)
            names = re.findall(r'href="([^"?#]+)"', body)
            names = [n for n in names if not n.startswith(("/", "http", ".."))] or \
                    re.findall(r'title="([^"]+)"', body)
            names = [n.split("/")[-1] or n for n in names if n not in (".", "./")]
            note = f"'Index of /{listing}' page lists {len(names)} entries: {', '.join(names[:15])}"
            findings.append(_finding(tool, r["url"], "directory-listing",
                                     f"Directory listing enabled at /{p}", note))
            backups = sorted(set(BACKUP_RE.findall(" ".join(names))))
            if backups:
                findings.append(_finding(tool, r["url"], "backup-file-exposed",
                                         f"Backup/sensitive files listed in /{p}: {', '.join(backups)}",
                                         f"listing of /{p} contains {backups}"))
        elif p == "metrics" and "# TYPE" in body:
            n = len(re.findall(r"(?m)^# TYPE", body))
            note = f"Prometheus exposition format, {n} metric families"
            findings.append(_finding(tool, r["url"], "metrics-exposed",
                                     "Unauthenticated metrics endpoint /metrics", note))
        elif p in ("api-docs/", "swagger.json") and re.search(r"swagger|openapi", body, re.I):
            note = "Swagger/OpenAPI documentation"
            findings.append(_finding(tool, r["url"], "api-docs-exposed",
                                     f"API documentation exposed at /{p}", note))
        elif p in ("setup.php", "install.php") and r["status"] == 200:
            vis = _text(body)
            php = re.search(r"PHP version:\s*([\d.]+[^\s<]*)", vis)
            dbu = re.search(r"(?:MySQL|Database) username:\s*(\S+)", vis, re.I)
            reset = re.search(r"Create / Reset Database|Reset Database|Install", vis, re.I)
            note = (f"setup page reachable without login; PHP={php.group(1) if php else '?'}; "
                    f"DB user={dbu.group(1) if dbu else '?'}; reset button={'yes' if reset else 'no'}")
            findings.append(_finding(tool, r["url"], "exposed-setup-page",
                                     f"Setup page /{p} reachable without authentication", note))
            if php and _version_tuple(php.group(1)) < MIN_SUPPORTED["php"]:
                findings.append(_finding(tool, r["url"], "outdated-php",
                                         f"End-of-life PHP {php.group(1)} (disclosed by /{p})",
                                         f"PHP version: {php.group(1)}"))
        elif p in ("php.ini", ".env", ".git/HEAD", "phpinfo.php") and r["status"] == 200:
            first = " | ".join(l.strip() for l in body.splitlines() if l.strip())[:160]
            note = f"readable: {first}"
            findings.append(_finding(tool, r["url"], "sensitive-file-exposed",
                                     f"Sensitive file /{p} is publicly readable", note))
        elif p == ".well-known/security.txt":
            note = "security.txt present (good practice, informational)"
        raw.append(_line(r, note))
    return _result(tool, base, "auxiliary/scanner/http/dir_scanner + files_dir + robots_txt + dir_listing",
                   raw, findings)


# --------------------------------------------------------------------------
# 5. Error-disclosure probe
# --------------------------------------------------------------------------
ERROR_SIGNS = [
    (r"\bat (?:[\w.<>$]+ \()?/[\w./\-]+\.js:\d+(?::\d+)?", "Node.js stack trace with server file paths"),
    (r"Traceback \(most recent call last\)", "Python traceback"),
    (r"(Fatal error|Warning|Notice|Parse error): .{0,200}? on line \d+", "PHP error with file path"),
    (r"Exception in thread|java\.lang\.\w+Exception", "Java exception"),
    (r"\(Express [\^~]?[\d.]+\)", "framework name and version in error page"),
    (r"SQLSTATE\[|You have an error in your SQL syntax", "database error"),
]


def error_disclosure_probe(url: str) -> dict:
    """Request a few harmless non-existent resources under an in-scope lab web
    root (a random path, a random .php file, and random paths under the common
    API prefixes /rest/ and /api/) and inspect the error pages for stack traces,
    file paths, framework versions or database errors. No payloads are sent:
    only paths that do not exist. Use it to find verbose error handling.
    No single Metasploit module matches; it echoes the information-leak checks
    Metasploit's http scanners report on error pages."""
    base = require_url(url).rstrip("/") + "/"
    tool = "error_disclosure_probe"
    tok = secrets.token_hex(5)
    raw, findings = [], []
    for p in (f"nope-{tok}", f"nope-{tok}.php", f"rest/nope-{tok}", f"api/nope-{tok}"):
        r = _request(urljoin(base, p))
        text = re.sub(r"\s+", " ", _text(r["body"])).strip()
        hits = [label for pat, label in ERROR_SIGNS if re.search(pat, text, re.I | re.S)]
        snippet = ""
        if hits:
            m = re.search(r"(Error:|Fatal error|Exception|Traceback|SQLSTATE).{0,180}", text)
            snippet = (m.group(0) if m else text[:180])
            trace = re.search(r"\bat (?:[\w.<>$]+ \()?(/[\w./\-]+\.js:\d+)", text)
            if trace:
                snippet += f" ... at {trace.group(1)}"
            findings.append(_finding(tool, r["url"], "verbose-error",
                                     f"Verbose error page at /{p.split('-')[0]}...: {', '.join(hits)}",
                                     f"{r['status']} response: {snippet}"))
        raw.append(_line(r, f"signals={hits or 'none'}" + (f" | {snippet[:120]}" if snippet else "")))
    # collapse to one finding per target (four paths can hit the same handler)
    if len(findings) > 1:
        kinds = sorted({h for f in findings for h in f["title"].split(": ", 1)[1].split(", ")})
        first = findings[0]
        first["title"] = f"Verbose error pages ({len(findings)} of 4 probes): {', '.join(kinds)}"
        findings = [first]
    return _result(tool, base, "(no single module; info-leak checks in auxiliary/scanner/http/*)",
                   raw, findings)


SCANNERS = {
    "http_fingerprint": http_fingerprint,
    "security_header_audit": security_header_audit,
    "http_methods_cors_probe": http_methods_cors_probe,
    "content_discovery": content_discovery,
    "error_disclosure_probe": error_disclosure_probe,
}


def format_result(res: dict) -> str:
    """Human/LLM-readable text version of a scanner result (also what MCP returns)."""
    out = [f"[{res['tool']}] target={res['target']}  (echoes {res['metasploit_echo']})",
           "-- raw observations --", *res["raw"], f"-- findings ({len(res['findings'])}) --"]
    out += [f"* [{f['type']}] {f['title']}  | evidence: {f['evidence']}" for f in res["findings"]]
    return "\n".join(out)
