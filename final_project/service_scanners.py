"""Partner A's service scanning toolkit: recon and enumeration only, no exploits.

Six scanners for the network-service lab (Metasploitable 2 in Docker on 127.0.0.1).
Each is a plain Python function that recon_server.py wraps as an MCP tool behind
the scope check and the approval token. Each one checks scope on its FIRST line,
and every connection it opens is checked again (`_connect`), so no scanner can
reach a host or port that is not in scope.py. None of them sends an exploit:
they read banners, speak the first steps of each protocol, and stop.

Things they deliberately do NOT do: trigger the vsftpd or UnrealIRCd backdoors,
open FTP data connections (a PASV reply names a port that is not on the
allowlist), write to SMB shares, guess passwords, or send input to a shell.

Each returns the same dict as web_scanners:
    {"tool", "target", "metasploit_echo", "raw": [observed lines],
     "findings": [{"type", "title", "evidence", "target", "tool"}]}
"""
from __future__ import annotations

import re
import secrets
import socket
import ssl
import struct
import time

from scope import PUBLISHED_AS, require_service_port, service_ports

TIMEOUT = 6.0


def _finding(tool, target, ftype, title, evidence):
    return {"type": ftype, "title": title, "evidence": evidence, "target": target, "tool": tool}


def _result(tool, target, echo, raw, findings):
    return {"tool": tool, "target": target, "metasploit_echo": echo, "raw": raw, "findings": findings}


def _connect(host: str, port: int, timeout: float = TIMEOUT) -> socket.socket:
    ip, port = require_service_port(host, port)          # every connection is scope-checked
    return socket.create_connection((ip, port), timeout=timeout)


def _label(ip: str, port: int) -> str:
    inner = PUBLISHED_AS.get((ip, port))
    return f"{ip}:{port}" + (f" (container port {inner})" if inner else "")


def _vt(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def _printable(b: bytes, limit: int = 300) -> str:
    t = b.decode("latin-1")
    t = re.sub(r"[^\x20-\x7e\n]", ".", t).replace("\r", "")
    return " | ".join(l.strip() for l in t.splitlines() if l.strip())[:limit]


# --------------------------------------------------------------------------
# 1. Service and version scan (python-nmap, nmap -sV)
# --------------------------------------------------------------------------
# product regex, version test, finding type, title. Only versions whose advisories we verified
# on NVD get a finding; everything else is reported in the raw output only.
VERSION_SIGNATURES = [
    (r"^vsftpd$", lambda v: v == "2.3.4", "vsftpd-234-backdoor",
     "vsftpd {v} on FTP: the release that shipped with a backdoor"),
    (r"^OpenSSH$", lambda v: _vt(v) <= (7, 7), "openssh-user-enum",
     "OpenSSH {v} is 7.7 or older: username enumeration"),
    (r"^ProFTPD$", lambda v: _vt(v) < (1, 3, 3), "proftpd-131-outdated",
     "Outdated ProFTPD {v} FTP server"),
    (r"^MySQL$", lambda v: v.startswith("5.0."), "mysql-50-eol",
     "End-of-life MySQL {v} database server"),
    (r"^PostgreSQL", lambda v: v.startswith("8.3"), "postgresql-83-eol",
     "End-of-life PostgreSQL {v} database server"),
    (r"^distccd$", lambda v: True, "distccd-exposed",
     "distcc daemon (distccd {v}) reachable without access restriction"),
]
NMAP_ARGS = "-sT -sV -Pn -n --version-intensity 7 --host-timeout 300s"


def service_version_scan(host: str) -> dict:
    """Find which service ports of an in-scope lab host are open and what software
    and version answers on each (nmap -sV: TCP connect scan plus version probes).
    Scans ONLY the host's allowlisted service ports, never a range, and no NSE
    scripts. Flags software whose version carries a verified advisory: vsftpd
    2.3.4, OpenSSH 7.7 or older, ProFTPD before 1.3.3, MySQL 5.0, PostgreSQL 8.3,
    and an exposed distccd. Use it first on a new service host; then use the
    other service scanners on the ports it finds. Echoes Metasploit
    auxiliary/scanner/portscan/tcp plus db_nmap -sV."""
    ports = service_ports(host)                           # scope check: refuses unknown hosts
    ip = require_service_port(host, ports[0])[0]
    ports = [require_service_port(ip, p)[1] for p in ports]
    import nmap                                           # python-nmap (needs the nmap binary)
    tool = "service_version_scan"
    nm = nmap.PortScanner()
    t0 = time.time()
    scan = nm.scan(hosts=ip, ports=",".join(map(str, ports)), arguments=NMAP_ARGS)
    raw = [f"$ {nm.command_line()}  ({time.time() - t0:.0f} s)"]
    findings = []
    tcp = scan["scan"].get(ip, {}).get("tcp", {})
    for port in sorted(tcp):
        d = tcp[port]
        line = " ".join(x for x in (d["product"], d["version"], f"({d['extrainfo']})" if d["extrainfo"] else "") if x)
        raw.append(f"{_label(ip, port):<32} {d['state']:<6} {d['name']:<12} {line}")
        if d["state"] != "open":
            continue
        for prod_re, test, ftype, title in VERSION_SIGNATURES:
            if re.search(prod_re, d["product"]) and test(d["version"]):
                ver = d["version"] or "?"
                findings.append(_finding(tool, f"{ip}:{port}", ftype, title.format(v=ver),
                                         f"nmap -sV {port}/tcp: {d['name']} {line}"))
                break
    if not tcp:
        raw.append("(nmap returned no ports: is the lab container running?)")
    return _result(tool, ip, "auxiliary/scanner/portscan/tcp + db_nmap -sV", raw, findings)


# --------------------------------------------------------------------------
# 2. Banner grab (socket)
# --------------------------------------------------------------------------
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def _read(sock: socket.socket, seconds: float, telnet: bool | None = False,
          until: bytes | None = None) -> bytes:
    """Read what the server sends for up to `seconds`. In telnet mode (telnet=None: only if the
    stream opens with IAC), refuse every option the server proposes (IAC DO x -> WONT x,
    IAC WILL x -> DONT x) and strip the IAC bytes. Nothing else is ever sent."""
    data, deadline = b"", time.time() + seconds
    sock.settimeout(0.5)
    while time.time() < deadline and len(data) < 8192:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            if data and telnet is not True and until is None:
                break
            continue
        if not chunk:
            break
        if telnet is None:                                  # auto: telnet only if it opens with IAC
            telnet = chunk[0] == IAC
        if telnet:
            out, i = b"", 0
            while i < len(chunk):
                if chunk[i] == IAC and i + 1 < len(chunk):
                    cmd = chunk[i + 1]
                    if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(chunk):
                        reply = WONT if cmd in (DO, DONT) else DONT
                        sock.sendall(bytes([IAC, reply, chunk[i + 2]]))
                        i += 3
                        continue
                    if cmd == SB:
                        end = chunk.find(bytes([IAC, SE]), i)
                        i = len(chunk) if end < 0 else end + 2
                        continue
                    i += 2
                    continue
                out += chunk[i:i + 1]
                i += 1
            chunk = out
        data += chunk
        if until and until in data:
            break
    return data


def banner_grab(host: str, port: int) -> dict:
    """Connect to one in-scope lab service port and record what it announces, the way an
    attacker's first connection would see it. Mostly passive (it reads and sends nothing);
    it only speaks the minimum each protocol needs to show itself: refuses telnet options,
    answers the VNC (RFB) version line to learn the offered authentication, and registers
    a throwaway IRC nickname to read the IRC server version, then quits. Never types into
    a shell. Detects an unauthenticated root shell, telnet logins in cleartext, default
    credentials printed in a login banner, VNC with only legacy password auth, and the
    UnrealIRCd 3.2.8.1 release that was backdoored. Use it on ports the version scan could
    not fully identify (bindshell, telnet, VNC, IRC). Echoes Metasploit's
    auxiliary/scanner/telnet/telnet_version, vnc/vnc_none_auth and similar banner modules."""
    ip, port = require_service_port(host, port)
    tool, target = "banner_grab", f"{ip}:{port}"
    raw, findings = [f"connect {_label(ip, port)}"], []
    with _connect(ip, port) as s:
        first = _read(s, 6.0, telnet=None)
        text = _printable(first, 900)
        raw.append(f"announced ({len(first)} bytes): {text or '(nothing)'}")
        if len(first) > 5 and first[4] == 10:              # MySQL handshake v10: version string
            raw.append(f"MySQL handshake, server version {first[5:].split(bytes(1))[0].decode('latin-1')}")
        if re.search(rb"root@[\w.-]+:[^\n]*#", first):
            prompt = re.search(r"root@[\w.-]+:[^ |]*#", text)
            findings.append(_finding(tool, target, "bindshell-root",
                                     f"Unauthenticated root shell listening on port {port}",
                                     f"on connect, before any input, the service printed the shell prompt "
                                     f"'{prompt.group(0) if prompt else 'root@...#'}'"))
        prompt = re.search(rb"([^\r\n]*login:)\s*$", first)
        if prompt:
            findings.append(_finding(tool, target, "telnet-cleartext",
                                     f"Telnet login prompt on port {port} (credentials sent in cleartext)",
                                     f"server negotiated telnet options, printed a {len(first)}-byte banner and "
                                     f"prompted '{prompt.group(1).decode('latin-1').strip()}'"))
        cred = re.search(r"[Ll]ogin with (\S+?)/(\S+?)[\s.|]", text + " ")
        if cred:
            findings.append(_finding(tool, target, "credentials-in-banner",
                                     f"Login banner on port {port} prints a username and password",
                                     f"banner text: '...Login with {cred.group(1)}/{cred.group(2)}...'"))
        if first.startswith(b"RFB "):
            ver = first[:12].decode("ascii", "replace").strip()
            s.sendall(first[:12])                          # echo the version: RFB handshake step 1
            sec = _read(s, 4.0, until=b"\x00")
            if ver == "RFB 003.003" and len(sec) >= 4:
                kind = struct.unpack(">I", sec[:4])[0]
                names = {0: "connection failed", 1: "None (no authentication)", 2: "VNC Authentication"}
                raw.append(f"RFB 3.3 security type offered: {kind} = {names.get(kind, 'other')}")
                if kind == 1:
                    findings.append(_finding(tool, target, "vnc-no-auth", "VNC server requires no authentication",
                                             f"{ver}, security type 1 (None)"))
                elif kind == 2:
                    findings.append(_finding(tool, target, "vnc-weak-auth",
                                             f"VNC on port {port} protected only by legacy VNC password authentication",
                                             f"{ver} handshake; the only security type offered is 2 (VNC "
                                             "Authentication, DES challenge, 8-character password)"))
            else:
                raw.append(f"{ver}; security types: {sec[:16].hex()}")
        if b"NOTICE AUTH" in first or port == 6667:
            nick = "scan" + secrets.token_hex(3)
            s.sendall(f"NICK {nick}\r\nUSER {nick} 0 * :it7075 lab scan\r\n".encode())
            reg = _read(s, 25.0, until=b" 004 ")
            s.sendall(b"QUIT :lab scan done\r\n")
            m = re.search(rb" 002 \S+ :(.*running version (\S+))", reg)
            raw.append("after IRC registration: " + (m.group(1).decode("latin-1") if m else _printable(reg, 200)))
            if m and m.group(2).decode().lower().startswith("unreal3.2.8.1"):
                findings.append(_finding(tool, target, "unrealircd-backdoor",
                                         f"UnrealIRCd 3.2.8.1 IRC server on port {port} (backdoored release)",
                                         f"IRC 002 reply: '{m.group(1).decode('latin-1')[:90]}'"))
    return _result(tool, target, "auxiliary/scanner/telnet/telnet_version + vnc/vnc_none_auth + banner checks",
                   raw, findings)


# --------------------------------------------------------------------------
# 3. Anonymous FTP check (ftplib, control channel only)
# --------------------------------------------------------------------------
def ftp_anonymous_check(host: str, port: int) -> dict:
    """Check an in-scope lab FTP port (21 or 2121 in this lab) for anonymous login (user 'anonymous', no real
    password) and for cleartext-only authentication (no AUTH TLS in FEAT). Uses the
    control channel only (banner, FEAT, SYST, PWD); it never opens a data connection or
    lists, downloads or uploads files. Echoes Metasploit auxiliary/scanner/ftp/anonymous
    and auxiliary/scanner/ftp/ftp_version."""
    ip, port = require_service_port(host, port)
    import ftplib
    tool, target = "ftp_anonymous_check", f"{ip}:{port}"
    raw, findings = [f"connect {_label(ip, port)}"], []
    ftp = ftplib.FTP(timeout=TIMEOUT)
    try:
        _connect(ip, port).close()                          # scope re-check before ftplib connects
        welcome = ftp.connect(ip, port)
        raw.append(f"banner: {welcome}")
        try:
            feat = ftp.sendcmd("FEAT")
        except ftplib.Error as e:
            feat = str(e)
        feats = [l.strip() for l in feat.splitlines()[1:-1]]
        raw.append(f"FEAT: {', '.join(feats) or feat.splitlines()[0]}")
        if not any(f.upper().startswith("AUTH") for f in feats):
            findings.append(_finding(tool, target, "ftp-cleartext-auth",
                                     f"FTP on port {port} offers no TLS: logins cross the network in cleartext",
                                     f"FEAT lists no AUTH TLS ({', '.join(feats) or feat.splitlines()[0]})"))
        try:
            resp = ftp.login("anonymous", "lab-scan@example.invalid")
            raw.append(f"USER anonymous / PASS <email> -> {resp}")
            raw.append(f"SYST -> {ftp.sendcmd('SYST')}")
            raw.append(f"PWD  -> {ftp.sendcmd('PWD')}")
            findings.append(_finding(tool, target, "ftp-anonymous-login",
                                     f"Anonymous FTP login allowed on port {port}",
                                     f"USER anonymous accepted: '{resp}'"))
        except ftplib.error_perm as e:
            raw.append(f"USER anonymous -> refused: {e}")
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()
    return _result(tool, target, "auxiliary/scanner/ftp/anonymous + auxiliary/scanner/ftp/ftp_version",
                   raw, findings)


# --------------------------------------------------------------------------
# 4. SMB share enumeration (impacket, null session, read-only)
# --------------------------------------------------------------------------
def smb_enum_shares(host: str, port: int) -> dict:
    """Enumerate SMB on an in-scope lab port with an anonymous (null) session: the
    server's OS and exact Samba version string, whether message signing is required,
    the list of shares, and which disk shares an anonymous user can read (one directory
    listing each). Read-only: it never writes, creates or deletes anything. Flags null
    sessions, anonymously readable shares, signing not required, and Samba 3.0.0 to
    3.0.25rc3 (the "username map script" command-injection range). In this lab SMB
    (container port 445) is published on 1445; 139 is NetBIOS. Echoes Metasploit
    auxiliary/scanner/smb/smb_version and auxiliary/scanner/smb/smb_enumshares."""
    ip, port = require_service_port(host, port)
    from impacket.smbconnection import SMBConnection
    tool, target = "smb_enum_shares", f"{ip}:{port}"
    raw, findings = [f"connect {_label(ip, port)} (SMB, null session: user '' password '')"], []
    _connect(ip, port).close()                              # scope re-check before impacket connects
    conn = SMBConnection(ip, ip, sess_port=port, timeout=TIMEOUT)
    try:
        conn.login("", "")
        lanman = getattr(conn.getSMBServer(), "get_server_lanman", lambda: "")() or ""
        os_name, signing = conn.getServerOS(), conn.isSigningRequired()
        raw.append(f"dialect {conn.getDialect()!r}; native OS '{os_name}'; native LAN manager '{lanman}'; "
                   f"domain '{conn.getServerDomain()}'; name '{conn.getServerName()}'; signing required: {signing}")
        shares = [(s["shi1_netname"][:-1], s["shi1_type"], s["shi1_remark"][:-1]) for s in conn.listShares()]
        raw.append("shares: " + "; ".join(f"{n} (type {t:#x}, '{r}')" for n, t, r in shares))
        findings.append(_finding(tool, target, "smb-null-session",
                                 f"SMB on port {port} accepts an anonymous null session and lists {len(shares)} shares",
                                 f"null session login succeeded; shares: {', '.join(n for n, _, _ in shares)}"))
        readable = []
        for name, stype, _ in shares:
            if stype & 0xFFFF != 0:                         # disk shares only (not IPC$, printers)
                continue
            try:
                names = [f.get_longname() for f in conn.listPath(name, "*")]
                names = [n for n in names if n not in (".", "..")]
                readable.append(name)
                raw.append(f"  \\\\{name}: anonymous READ ok, {len(names)} entries: {', '.join(names[:12])}")
            except Exception as e:
                raw.append(f"  \\\\{name}: anonymous read denied ({str(e).split('(')[0].strip()[:60]})")
        if readable:
            findings.append(_finding(tool, target, "smb-anonymous-share-read",
                                     f"Share(s) readable without credentials: {', '.join(readable)}",
                                     f"anonymous directory listing succeeded on {', '.join(readable)}"))
        m = re.search(r"Samba (\d+\.\d+\.\d+)(\S*)", lanman)
        if m and (3, 0, 0) <= _vt(m.group(1)) <= (3, 0, 25):
            findings.append(_finding(tool, target, "samba-usermap-script",
                                     f"Samba {m.group(1)}{m.group(2)} is in the 'username map script' "
                                     "command-injection range (3.0.0 to 3.0.25rc3)",
                                     f"SMB session setup native LAN manager: '{lanman}'"))
        if not signing:
            findings.append(_finding(tool, target, "smb-signing-not-required",
                                     f"SMB message signing not required on port {port}",
                                     "server security mode: signing enabled but not required"))
    finally:
        conn.close()
    return _result(tool, target, "auxiliary/scanner/smb/smb_version + auxiliary/scanner/smb/smb_enumshares",
                   raw, findings)


# --------------------------------------------------------------------------
# 5. SMTP enumeration (smtplib)
# --------------------------------------------------------------------------
def smtp_user_enum(host: str, port: int) -> dict:
    """Check an in-scope lab mail server: its banner, the ESMTP extensions EHLO
    advertises, and whether the VRFY command confirms which local accounts exist.
    Asks about exactly two names, 'root' and a random name that cannot exist, and
    compares the answers (port 25 in this lab); it sends no mail and tries no relaying. Echoes Metasploit
    auxiliary/scanner/smtp/smtp_version and auxiliary/scanner/smtp/smtp_enum."""
    ip, port = require_service_port(host, port)
    import smtplib
    tool, target = "smtp_user_enum", f"{ip}:{port}"
    raw, findings = [f"connect {_label(ip, port)}"], []
    _connect(ip, port).close()                              # scope re-check before smtplib connects
    smtp = smtplib.SMTP(timeout=TIMEOUT, local_hostname="lab-scanner.invalid")
    try:
        code, banner = smtp.connect(ip, port)
        raw.append(f"banner: {code} {banner.decode('latin-1')}")
        code, ehlo = smtp.ehlo()
        raw.append(f"EHLO -> {code}: " + ", ".join(ehlo.decode("latin-1").splitlines()[1:]))
        fake = "nosuchuser" + secrets.token_hex(3)
        answers = {}
        for user in ("root", fake):
            c, msg = smtp.docmd("VRFY", user)
            answers[user] = c
            raw.append(f"VRFY {user} -> {c} {msg.decode('latin-1')}")
        if answers["root"] in (250, 251, 252) and answers[fake] >= 500:
            findings.append(_finding(tool, target, "smtp-user-enum",
                                     f"SMTP VRFY on port {port} reveals which user accounts exist",
                                     f"VRFY root -> {answers['root']}, VRFY {fake} -> {answers[fake]}"))
        smtp.quit()
    finally:
        smtp.close()
    return _result(tool, target, "auxiliary/scanner/smtp/smtp_version + auxiliary/scanner/smtp/smtp_enum",
                   raw, findings)


# --------------------------------------------------------------------------
# 6. TLS probe (ssl): protocol, 3DES, certificate
# --------------------------------------------------------------------------
def _tls_handshake(ip: str, port: int, ctx: ssl.SSLContext) -> ssl.SSLSocket:
    s = _connect(ip, port)
    try:
        if port == 25:                                      # SMTP: upgrade with STARTTLS
            _read(s, 3.0)
            s.sendall(b"EHLO lab-scanner.invalid\r\n"); _read(s, 3.0)
            s.sendall(b"STARTTLS\r\n")
            if not _read(s, 3.0).startswith(b"220"):
                raise ssl.SSLError("STARTTLS refused")
        elif port == 5432:                                  # PostgreSQL: SSLRequest message
            s.sendall(struct.pack(">II", 8, 80877103))
            if s.recv(1) != b"S":
                raise ssl.SSLError("server does not offer SSL")
        s.settimeout(TIMEOUT)
        return ctx.wrap_socket(s, server_hostname=None)
    except Exception:
        s.close()
        raise


def _ctx(legacy: bool, ciphers: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # we inspect the cert ourselves
    if legacy:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers((ciphers or "ALL") + ":@SECLEVEL=0")
    return ctx


def tls_probe(host: str, port: int) -> dict:
    """Probe TLS on an in-scope lab port (port 25 is upgraded with SMTP STARTTLS, 5432
    with PostgreSQL's SSLRequest, anything else is spoken to directly). Three handshakes:
    a modern one (TLS 1.2 or newer), a legacy one (TLS 1.0 allowed) that records the
    protocol, cipher and certificate, and one offering only Triple-DES suites. Reports
    servers limited to deprecated TLS versions, 3DES (Sweet32), expired or self-signed
    certificates and RSA keys under 2048 bits. Sends no application data. Echoes
    Metasploit auxiliary/scanner/ssl/ssl_version (and sslscan)."""
    ip, port = require_service_port(host, port)
    from cryptography import x509
    tool, target = "tls_probe", f"{ip}:{port}"
    raw, findings = [f"connect {_label(ip, port)}"], []
    try:
        with _tls_handshake(ip, port, _ctx(legacy=False)) as t:
            raw.append(f"modern handshake (TLS 1.2+): OK, {t.version()} {t.cipher()[0]}")
            modern = True
    except (ssl.SSLError, OSError) as e:
        raw.append(f"modern handshake (TLS 1.2+): FAILED ({getattr(e, 'reason', None) or e})")
        modern = False
    try:
        with _tls_handshake(ip, port, _ctx(legacy=True)) as t:
            proto, cipher, der = t.version(), t.cipher()[0], t.getpeercert(binary_form=True)
        raw.append(f"legacy handshake (TLS 1.0+ allowed): OK, {proto} {cipher}")
    except (ssl.SSLError, OSError) as e:
        raw.append(f"legacy handshake: FAILED ({getattr(e, 'reason', None) or e}); no TLS here")
        return _result(tool, target, "auxiliary/scanner/ssl/ssl_version", raw, findings)
    if not modern:
        findings.append(_finding(tool, target, "tls-legacy-protocol",
                                 f"TLS on port {port} only negotiates deprecated {proto}",
                                 f"TLS 1.2+ handshake failed; with TLS 1.0 allowed it negotiated {proto} {cipher}"))
    try:
        ctx3 = _ctx(legacy=True, ciphers="DES-CBC3-SHA:EDH-RSA-DES-CBC3-SHA")
    except ssl.SSLError:
        ctx3 = None
        raw.append(f"3DES-only handshake: NOT TESTED (this client's {ssl.OPENSSL_VERSION} offers no 3DES suites)")
    try:
        if ctx3 is None:
            raise LookupError
        with _tls_handshake(ip, port, ctx3) as t:
            raw.append(f"3DES-only handshake: ACCEPTED, {t.version()} {t.cipher()[0]}")
            findings.append(_finding(tool, target, "tls-3des-sweet32",
                                     f"TLS on port {port} accepts Triple-DES (64-bit block) cipher suites",
                                     f"offered only 3DES suites; server chose {t.cipher()[0]}"))
    except LookupError:
        pass
    except (ssl.SSLError, OSError) as e:
        raw.append(f"3DES-only handshake: refused ({getattr(e, 'reason', None) or e})")
    cert = x509.load_der_x509_certificate(der)
    cn = lambda n: ", ".join(f"{a.oid._name}={a.value}" for a in n if a.oid._name in ("commonName", "organizationName"))
    subj, iss = cn(cert.subject), cn(cert.issuer)
    end, bits = cert.not_valid_after_utc, getattr(cert.public_key(), "key_size", 0)
    sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "?"
    raw.append(f"certificate: subject '{subj}'; issuer '{iss}'; valid {cert.not_valid_before_utc:%Y-%m-%d} "
               f"to {end:%Y-%m-%d}; {type(cert.public_key()).__name__.replace('_', '')} {bits} bits; {sig}")
    if end.timestamp() < time.time():
        findings.append(_finding(tool, target, "tls-cert-expired", f"TLS certificate on port {port} expired",
                                 f"notAfter {end:%Y-%m-%d} (subject '{subj}')"))
    if subj == iss:
        findings.append(_finding(tool, target, "tls-cert-self-signed", f"Self-signed TLS certificate on port {port}",
                                 f"subject == issuer == '{subj}'"))
    if 0 < bits < 2048:
        findings.append(_finding(tool, target, "tls-weak-key", f"TLS certificate on port {port} uses a {bits}-bit RSA key",
                                 f"public key {bits} bits (minimum 2048)"))
    return _result(tool, target, "auxiliary/scanner/ssl/ssl_version", raw, findings)


SCANNERS = {
    "service_version_scan": service_version_scan,
    "banner_grab": banner_grab,
    "ftp_anonymous_check": ftp_anonymous_check,
    "smb_enum_shares": smb_enum_shares,
    "smtp_user_enum": smtp_user_enum,
    "tls_probe": tls_probe,
}
