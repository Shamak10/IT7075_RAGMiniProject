"""Build the IT 7075 final project report PDF from the saved results.

usage: build_report.py FINAL_PROJECT_DIR FIGURE_DIR OUTPUT_PDF [VIDEO_URL]
Numbers that can change (hosted service run, integrated agent run) are read from results/.
"""
import csv
import json
import sys
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

ROOT, FIG, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
VIDEO = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else None
R = ROOT / "results"
REPO = "https://github.com/Shamak10/IT7075_RAGMiniProject/tree/main/final_project"

# ------------------------------------------------------------------ styles
ss = getSampleStyleSheet()
BLUE = colors.HexColor("#1f4e9c")
GRID = colors.HexColor("#c9ced6")
HEAD = colors.HexColor("#e8edf5")
body = ParagraphStyle("body", parent=ss["Normal"], fontName="Helvetica", fontSize=9.6, leading=12.6,
                      spaceAfter=5, alignment=TA_LEFT)
small = ParagraphStyle("small", parent=body, fontSize=7.6, leading=9.2, spaceAfter=0)
cell = ParagraphStyle("cell", parent=body, fontSize=7.9, leading=9.6, spaceAfter=0)
cellb = ParagraphStyle("cellb", parent=cell, fontName="Helvetica-Bold")
h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=13.5, leading=16,
                    textColor=BLUE, spaceBefore=10, spaceAfter=5)
h2 = ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=10, spaceBefore=4, spaceAfter=3)
title = ParagraphStyle("title", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=20, leading=24,
                       alignment=TA_LEFT, spaceAfter=4)
sub = ParagraphStyle("sub", parent=body, fontSize=11, textColor=colors.HexColor("#444444"))
cap = ParagraphStyle("cap", parent=small, textColor=colors.HexColor("#555555"), spaceAfter=6)


def P(t, st=body):
    return Paragraph(t, st)


def code(t):
    return f'<font face="Courier" size="8.6">{t}</font>'


def table(rows, widths, header=True, style=cell, zebra=True, font=None):
    st = font or style
    data = [[c if not isinstance(c, str) else Paragraph(c, cellb if (header and i == 0) else st)
             for c in row] for i, row in enumerate(rows)]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    cmds = [("GRID", (0, 0), (-1, -1), 0.4, GRID), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3.5), ("RIGHTPADDING", (0, 0), (-1, -1), 3.5),
            ("TOPPADDING", (0, 0), (-1, -1), 2.2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.2)]
    if header:
        cmds.append(("BACKGROUND", (0, 0), (-1, 0), HEAD))
    if zebra:
        for i in range(2 if header else 1, len(rows), 2):
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f7f8fa")))
    t.setStyle(TableStyle(cmds))
    return t


def read_csv(p):
    return list(csv.DictReader(open(p))) if p.exists() else []


# ------------------------------------------------------------------ data from results/
web_cmp = read_csv(R / "model_comparison.csv")
svc_cmp = read_csv(R / "model_comparison_service.csv")
svc_hosted = {r["stage"]: r for r in svc_cmp if "self-hosted" in r["where"]}
svc_api = {r["stage"]: r for r in svc_cmp if r["where"] == "paid API"}
integ_p = R / "agent_transcript_integrated.json"
integ = json.loads(integ_p.read_text()) if integ_p.exists() else None
web_agent = json.loads((R / "agent_transcript.json").read_text())


def side(tool):
    svc = {"service_version_scan", "banner_grab", "ftp_anonymous_check", "smb_enum_shares",
           "smtp_user_enum", "tls_probe"}
    return "service" if tool in svc else "KB" if tool.startswith("lookup_") else "web"


if integ:
    dec = [a["decision"] for a in integ["approvals"]]
    i_appr, i_den = dec.count("approved"), sum(d.startswith("denied") for d in dec)
    i_ref = dec.count("refused_out_of_scope")
    i_scans = [c for c in integ["calls"] if c["gated"]]
    i_ran = [c for c in i_scans if c["outcome"] == "ran"]
    i_web = sum(side(c["tool"]) == "web" for c in i_ran)
    i_svc = sum(side(c["tool"]) == "service" for c in i_ran)
    i_look = [c["tool"] for c in integ["calls"] if not c["gated"]]
    i_cost = integ["input_tokens"] / 1e6 * 1.0 + integ["output_tokens"] / 1e6 * 5.0

story = []

# ------------------------------------------------------------------ page 1
story += [P("An AI Security Analyst for Our Own Lab", title),
          P("IT 7075 Final Project Report &middot; team report", sub), Spacer(1, 8)]
story.append(table([
    ["Team", "<b>Dharmin Patel</b> (Partner A, service side) &middot; <b>Shamak Patel</b> (Partner B, web side)"],
    ["Repository", f'<link href="{REPO}" color="blue">{REPO}</link> (private; instructor and TA are collaborators)'],
    ["Video", f'<link href="{VIDEO}" color="blue">{VIDEO}</link>' if VIDEO else "<i>add the video link before submitting</i>"],
    ["Date", "December 2026"]], [1.1 * inch, 6.0 * inch], header=False, zebra=False, font=body))
story.append(Spacer(1, 10))
agent_line = (f"One agent over both toolsets ran {i_web} web and {i_svc} service scans that a person approved, "
              f"refused {i_ref} out-of-scope proposal(s) before asking anyone, and wrote one report. " if integ else "")
story.append(P(
    "We built a three-target lab on our own machines (Metasploitable 2, OWASP Juice Shop and DVWA, all "
    "published to 127.0.0.1 only), wrote <b>11 Python scanners</b> that echo Metasploit's recon modules, "
    "put two brakes on them (a scope allowlist enforced in code, and a typed-APPROVE gate the model cannot "
    "skip), and built the analyst three ways: a chain, retrieval, and an agent over MCP. The scanners "
    "produced <b>55 findings of 42 types</b>; every one is grounded in a cited knowledge-base entry. "
    "Grounding rose from <b>14 of 55 findings on the course knowledge bases to 55 of 55 on ours</b>. "
    "With retrieval the paid model went from guessing (wrong-version CVEs, CWE 21/27 on the service side) "
    "to 27/27 on CWE, OWASP and severity. " + agent_line +
    "Every number in this report comes from the saved notebook <i>final_project.ipynb</i> and the files in "
    "<i>results/</i>."))
story.append(Spacer(1, 4))
story.append(P("<b>Contents.</b> 1 Scope and lab &middot; 2 Findings across both sides &middot; 3 Toolkit and "
               "brakes &middot; 4 Knowledge bases and coverage &middot; 5 Chain vs retrieval vs agent &middot; "
               "6 Hosted model vs paid API &middot; 7 Earlier modules &middot; 8 Reflections"))

# ------------------------------------------------------------------ 1 scope
story += [P("1. Scope and lab", h1),
          P("The only targets are three intentionally vulnerable systems in Docker on our own laptops, each "
            "published to <b>127.0.0.1 only</b>. Nothing else is in scope, and the code refuses anything else "
            "(Section 3).")]
story.append(table([
    ["Side", "Target", "How it runs", "Allowed host:ports"],
    ["Web (B)", "OWASP Juice Shop 20.5.0", code("bkimminich/juice-shop") + ", " + code("-p 127.0.0.1:3000:3000"), "127.0.0.1:3000"],
    ["Web (B)", "DVWA (Apache 2.4.25, PHP 7.0.30)", code("vulnerables/web-dvwa") + ", " + code("-p 127.0.0.1:8080:80"), "127.0.0.1:8080"],
    ["Service (A)", "Metasploitable 2", code("tleemcjr/metasploitable2") + " (linux/amd64), 13 ports on 127.0.0.1",
     "127.0.0.1: 21, 23, 25, 139, 1445, 1524, 2121, 2222, 3306, 3632, 5432, 5900, 6667"]],
    [0.8 * inch, 1.65 * inch, 2.55 * inch, 2.1 * inch]))
story.append(Spacer(1, 5))
story.append(P(
    "Metasploitable 2 is an x86 virtual machine and Partner A's laptop is Apple silicon, so we ran the same "
    "system as a Docker image, as the assignment allows. macOS already listens on 22 and 445, so the "
    "container's SSH is published on 2222 and its SMB on 1445; " + code("scope.PUBLISHED_AS") + " records the "
    "mapping and every scanner prints it. Metasploitable's NFS, r-services, Java RMI, DNS, X11 and Tomcat "
    "ports were never published, so they were never reachable (named as gaps in Section 2)."))
svc_hw = (svc_hosted.get("stage1", {}).get("where", "").replace("self-hosted (", "").rstrip(")")
          if svc_hosted else "")
story.append(P(
    "<b>Models.</b> The paid API is Anthropic " + code("claude-haiku-4-5") + " (key in a git-ignored "
    + code(".env") + "). The self-hosted model is " + code("qwen2.5:14b") + " (4-bit, 9 GB) under Ollama, "
    "run by " + code("hosted_model_colab.ipynb") + ": on a free Colab Tesla T4 for the web set (our documented "
    "alternative to Jetstream2)" + (f" and on Partner A's own {svc_hw} for the service set (flash attention and an 8-bit context cache, so the 9 GB model and its 16k context fit in the laptop's 16 GB)" if svc_hw else "") +
    ". Both models receive byte-identical frozen messages (" + code("results/model_inputs.json") + " and "
    + code("results/service_model_inputs.json") + ")."))
story.append(P(
    "<b>How evidence carries through.</b> The notebook saves the full raw output of every scanner run "
    "(" + code("results/web_scan_raw.json") + ", " + code("results/service_scan_raw.json") + "). Those exact "
    "findings feed Stage 1 (chain), Stage 2 (retrieval and the coverage check) and the findings table; "
    "Stage 3 (the agent) calls the same scanners itself through MCP."))

# ------------------------------------------------------------------ 2 findings
story += [P("2. Findings across both sides", h1),
          P("The scanners reported <b>55 findings</b>: 27 on the service side (5 Critical, 5 High, 12 Medium, "
            "5 Low) and 28 on the web side (4 High, 13 Medium, 9 Low, 2 Info). All 55 are grounded; none is "
            "labelled a gap. One row per finding type and target, most severe first; the full 55-row table "
            "with every evidence string is " + code("results/findings_table.md") + ", built by the notebook "
            "from the scanner output.")]
F = [
    ["Svc", ":21", "vsftpd 2.3.4, the backdoored release", "nmap -sV: ftp vsftpd 2.3.4", "CVE-2011-2523", "CWE-506", "A06", "Critical"],
    ["Svc", ":1524", "Unauthenticated root shell", "prompt root@metasploitable:/# on connect, no input sent", "none", "CWE-306", "A07", "Critical"],
    ["Svc", ":1445", "Samba 3.0.20, 'username map script' range", "SMB session setup: Samba 3.0.20-Debian", "CVE-2007-2447", "CWE-78", "A03", "Critical"],
    ["Svc", ":3632", "distccd reachable without restriction", "nmap -sV: distccd v1 ((GNU) 4.2.4)", "CVE-2004-2687", "CWE-306", "A07", "Critical"],
    ["Svc", ":6667", "UnrealIRCd 3.2.8.1, backdoored release", "IRC 002: running version Unreal3.2.8.1", "CVE-2010-2075", "CWE-506", "A06", "Critical"],
    ["Svc", ":23", "Telnet login in cleartext", "options negotiated; 'metasploitable login:'", "none (CVE-1999-0619 rejected)", "CWE-319", "A02", "High"],
    ["Svc", ":23", "Default credentials in the login banner", "'Login with msfadmin/msfadmin'", "none", "CWE-1392", "A07", "High"],
    ["Svc", ":2121", "Outdated ProFTPD 1.3.1", "nmap -sV: ProFTPD 1.3.1", "CVE-2008-4242, CVE-2011-4130", "CWE-1104", "A06", "High"],
    ["Svc", ":3306", "End-of-life MySQL 5.0", "MySQL 5.0.51a-3ubuntu5", "CVE-2009-2446", "CWE-1104", "A06", "High"],
    ["Svc", ":5432", "End-of-life PostgreSQL 8.3", "PostgreSQL DB 8.3.0 - 8.3.7", "CVE-2010-1447, CVE-2009-3229", "CWE-1104", "A06", "High"],
    ["Web", "DVWA", "Outdated Apache 2.4.25", "Server: Apache/2.4.25 (Debian)", "CVE-2017-3167, -7679, -7668, -9798, CVE-2019-0211", "CWE-1104", "A06", "High"],
    ["Web", "DVWA", "End-of-life PHP 7.0.30", "/setup.php: PHP version 7.0.30", "none listed", "CWE-1104", "A06", "High"],
    ["Web", "DVWA", "Setup page reachable without login", "/setup.php 200, DB user app, reset button", "none", "CWE-306", "A07", "High"],
    ["Web", "Juice", "Backup and key files listed in /ftp", "coupons_2013.md.bak, incident-support.kdbx, ...", "none", "CWE-530", "A01", "High"],
    ["Svc", ":2222", "OpenSSH 4.7p1 (7.7 or older): user enumeration", "nmap -sV: OpenSSH 4.7p1 Debian 8ubuntu1", "CVE-2018-15473", "CWE-1104", "A06", "Medium"],
    ["Svc", ":21", "Anonymous FTP login", "USER anonymous -> 230 Login successful.", "CVE-1999-0497", "CWE-284", "A01", "Medium"],
    ["Svc", ":21, :2121", "FTP without TLS", "FEAT lists no AUTH TLS", "none", "CWE-319", "A02", "Medium"],
    ["Svc", ":1445", "SMB null session lists 5 shares", "print$, tmp, opt, IPC$, ADMIN$", "none", "CWE-287", "A07", "Medium"],
    ["Svc", ":1445", "Share readable without credentials", "anonymous listing of tmp succeeded", "none", "CWE-284", "A01", "Medium"],
    ["Svc", ":1445", "SMB signing not required", "security mode: signing not required", "none", "CWE-300", "A07", "Medium"],
    ["Svc", ":5900", "VNC with only legacy password auth", "RFB 003.003, security type 2 only", "none", "CWE-521", "A07", "Medium"],
    ["Svc", ":25, :5432", "TLS 1.0 only", "TLS 1.2+ fails; negotiates TLSv1", "none", "CWE-327", "A02", "Medium"],
    ["Svc", ":25, :5432", "1024-bit RSA certificate key", "public key 1024 bits", "none", "CWE-326", "A02", "Medium"],
    ["Web", "both", "Cleartext HTTP, no TLS", "scheme=http, status 200", "none", "CWE-319", "A02", "Medium"],
    ["Web", "both", "Missing Content-Security-Policy", "header absent", "none", "CWE-693", "A05", "Medium"],
    ["Web", "Juice", "CORS allows any origin", "Access-Control-Allow-Origin: *", "none", "CWE-942", "A05", "Medium"],
    ["Web", "both", "Directory listings (/ftp, /config, /docs)", "Index of /config lists config.inc.php", "none", "CWE-548", "A01", "Medium"],
    ["Web", "Juice", "Unauthenticated /metrics", "Prometheus format, 51 metric families", "none", "CWE-200", "A01", "Medium"],
    ["Web", "DVWA", "Missing X-Frame-Options", "header absent", "none", "CWE-1021", "A05", "Medium"],
    ["Web", "DVWA", "Cookies without HttpOnly (2)", "Set-Cookie: PHPSESSID=&lt;redacted&gt;", "none", "CWE-1004", "A05", "Medium"],
    ["Web", "DVWA", "/php.ini publicly readable", "file contents returned", "none", "CWE-552", "A01", "Medium"],
    ["Svc", ":25", "SMTP VRFY reveals accounts", "VRFY root -> 252, random -> 550", "none (CVE-1999-0531 rejected)", "CWE-204", "A01", "Low"],
    ["Svc", ":25, :5432", "Expired certificate", "notAfter 2010-04-16", "none", "CWE-324", "A02", "Low"],
    ["Svc", ":25, :5432", "Self-signed certificate", "subject = issuer", "none", "CWE-295", "A07", "Low"],
    ["Web", "both", "Missing HSTS", "header absent", "none", "CWE-319", "A05", "Low"],
    ["Web", "DVWA", "Missing X-Content-Type-Options", "header absent", "none", "CWE-693", "A05", "Low"],
    ["Web", "DVWA", "Cookies without SameSite (2)", "Set-Cookie: security=&lt;redacted&gt;", "none", "CWE-1275", "A01", "Low"],
    ["Web", "DVWA", "Server header discloses version", "Server: Apache/2.4.25 (Debian)", "none", "CWE-497", "A05", "Low"],
    ["Web", "Juice", "robots.txt advertises /ftp", "Disallow: /ftp", "none", "CWE-200", "A05", "Low"],
    ["Web", "Juice", "API docs exposed", "Swagger at /api-docs/", "none", "CWE-200", "A05", "Low"],
    ["Web", "Juice", "Verbose error pages", "Node.js stack trace, Express ^4.22.1", "none", "CWE-209", "A04", "Low"],
    ["Web", "both", "Missing Referrer-Policy", "header absent", "none", "CWE-200", "A05", "Info"],
]
story.append(table([["Side", "Target", "Finding", "Evidence (scanner output)", "CVE", "CWE", "OWASP", "Severity"]] + F,
                   [0.36 * inch, 0.6 * inch, 1.62 * inch, 1.72 * inch, 1.1 * inch, 0.66 * inch, 0.53 * inch, 0.6 * inch],
                   style=small, font=small))
story.append(Spacer(1, 4))
story.append(P(
    "<b>Every CVE above was read from the NVD API</b> and kept only where NVD's affected-configuration list "
    "contains the version the lab runs. Rows with no CVE are grounded by their CWE plus a vendor or standards "
    "source (OWASP cheat sheets, RFC 8996, NIST SP 800-52, the smb.conf and Postfix manuals); all sources "
    "are in " + code("SOURCES.md") + "."))
story.append(P("<b>Gaps that remain, named.</b> All reported findings are grounded, but coverage of the lab "
               "is not complete:"))
for g in ["<b>Not testable from our client:</b> 3DES / Sweet32 (CVE-2016-2183). The laptop's OpenSSL 3.5 has no "
          "3DES suites, so " + code("tls_probe") + " records NOT TESTED rather than refused.",
          "<b>Not visible from a banner:</b> Debian weak keys (CVE-2008-0166). Distribution backports can make a "
          "version look older than the code is, so version findings are leads to confirm.",
          "<b>Not attempted by design (recon only):</b> SQL injection and XSS on the web side (they need attack "
          "payloads), password guessing on MySQL, PostgreSQL and VNC, triggering the vsftpd and UnrealIRCd "
          "backdoors, writing to the tmp share.",
          "<b>Out of our scope:</b> Metasploitable services we never published (NFS 2049, rpcbind 111, r-services "
          "512 to 514, Java RMI 1099, DNS 53, X11 6000, AJP and Tomcat 8009 and 8180)."]:
    story.append(P("&bull; " + g, ParagraphStyle("b", parent=body, leftIndent=10, spaceAfter=2)))

# ------------------------------------------------------------------ 3 toolkit and brakes
story += [P("3. Our toolkit and its brakes", h1),
          P("We wrote <b>11 scanners</b> (6 service, 5 web), each a plain Python function that "
            + code("recon_server.py") + " exposes as an MCP tool with a docstring saying what it checks, which "
            "ports it fits and which Metasploit module it echoes. Each tool produces finding types no other tool "
            "produces (the notebook checks this). They detect and enumerate; none sends an exploit.")]
story.append(table([
    ["Side", "Tool", "Python", "What it observed in our lab", "Metasploit module it echoes"],
    ["Svc", "service_version_scan", "python-nmap (-sT -sV, allowlisted ports only)", "vsftpd 2.3.4, ProFTPD 1.3.1, OpenSSH 4.7p1, MySQL 5.0, PostgreSQL 8.3, distccd", "portscan/tcp + db_nmap -sV"],
    ["Svc", "banner_grab", "socket", "root shell on 1524, telnet banner credentials, VNC auth type, UnrealIRCd version", "telnet_version, vnc_none_auth"],
    ["Svc", "ftp_anonymous_check", "ftplib (control channel only)", "anonymous login on 21; no AUTH TLS on 21 and 2121", "ftp/anonymous, ftp_version"],
    ["Svc", "smb_enum_shares", "impacket (null session, read-only)", "null session, Samba 3.0.20-Debian, readable tmp, signing off", "smb_version, smb_enumshares"],
    ["Svc", "smtp_user_enum", "smtplib", "VRFY root confirms accounts", "smtp_version, smtp_enum"],
    ["Svc", "tls_probe", "ssl, cryptography", "TLS 1.0 only, expired self-signed 1024-bit certificate", "ssl/ssl_version"],
    ["Web", "http_fingerprint", "urllib", "Apache 2.4.25, version banners", "http/http_version"],
    ["Web", "security_header_audit", "urllib", "missing headers, cleartext HTTP, cookie flags", "http/http_header"],
    ["Web", "http_methods_cors_probe", "urllib", "wildcard CORS, OPTIONS, TRACE", "http/options, http/trace"],
    ["Web", "content_discovery", "urllib", "listings, backups, setup page, metrics, API docs", "dir_scanner, files_dir, robots_txt"],
    ["Web", "error_disclosure_probe", "urllib", "Node.js stack traces", "info-leak checks in http/*"]],
    [0.36 * inch, 1.5 * inch, 1.4 * inch, 2.3 * inch, 1.54 * inch]))
story.append(Spacer(1, 5))
story.append(P(
    "The toolkit deliberately does not trigger the vsftpd or UnrealIRCd backdoors, open FTP data connections "
    "(a PASV reply names a port outside the allowlist), write to SMB shares, guess passwords, type into the "
    "shell on 1524, or send SQL injection and XSS payloads."))
story.append(P(
    "<b>Brake 1: one allowlist, fail closed.</b> " + code("scope.py") + " holds the only list of targets: "
    "literal IP addresses and ports, no DNS. Both labs share 127.0.0.1, so each port also has a role: web tools "
    "reach only 3000 and 8080, service tools only the Metasploitable ports. Without that, an HTTP probe sent to "
    "the root shell on 1524 would run GET as a shell command. Every scanner checks scope on its first line; "
    "every request, redirect and socket is checked again; nmap is only ever given the allowlisted ports."))
story.append(P(
    "<b>Brake 2: a human gate the model cannot skip.</b> The agent proposes a call; " + code("ApprovalGate")
    + " prints it and waits. Only the exact word APPROVE mints a one-time HMAC token bound to that tool and those "
    "arguments, keyed with a per-session secret that only the server process receives. The server refuses any "
    "scan without a valid token, so the model cannot call the server directly, change the target after "
    "approval, or reuse an approval. With no keyboard the gate denies."))


def brakes():
    d = Drawing(7.1 * inch, 1.75 * inch)
    W, H, gap = 1.22 * inch, 0.48 * inch, 0.2 * inch
    yA, yB = 1.05 * inch, 0.15 * inch
    xs = [i * (W + gap) for i in range(5)]
    names = [("Agent proposes", "tool + arguments"), ("Scope check", "one allowlist"), ("Human gate", "typed APPROVE"),
             ("MCP server", "scope + HMAC token"), ("Scanner runs", "rechecks every socket")]
    stops = {1: ("Refused", "0 connections"), 2: ("Denied", "no token minted"), 3: ("Refused", "token invalid")}
    labels = {1: "out of scope", 2: "not APPROVE", 3: "forged, reused"}
    grey = colors.HexColor("#8a8f98")

    def box(x, y, t, s, main=False):
        d.add(Rect(x, y, W, H, rx=5, ry=5, strokeColor=BLUE if main else grey, strokeWidth=1.6 if main else 0.8,
                   fillColor=colors.HexColor("#e6eefb") if main else colors.white))
        d.add(String(x + W / 2, y + H - 15, t, textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.6))
        d.add(String(x + W / 2, y + 8, s, textAnchor="middle", fontName="Helvetica", fontSize=7.4,
                     fillColor=colors.HexColor("#444444")))

    def arrow(x1, y1, x2, y2):
        d.add(Line(x1, y1, x2, y2, strokeColor=grey, strokeWidth=0.8))
        if y1 == y2:
            d.add(Polygon([x2, y2, x2 - 5, y2 + 3, x2 - 5, y2 - 3], fillColor=grey, strokeColor=grey))
        else:
            d.add(Polygon([x2, y2, x2 - 3, y2 + 5, x2 + 3, y2 + 5], fillColor=grey, strokeColor=grey))

    for i, (t, s) in enumerate(names):
        box(xs[i], yA, t, s, main=(i == 4))
        if i < 4:
            arrow(xs[i] + W, yA + H / 2, xs[i + 1], yA + H / 2)
    for i, (t, s) in stops.items():
        box(xs[i], yB, t, s)
        arrow(xs[i] + W / 2, yA, xs[i] + W / 2, yB + H)
        d.add(String(xs[i] + W / 2 + 4, (yA + yB + H) / 2 - 3, labels[i], fontName="Helvetica", fontSize=7,
                     fillColor=colors.HexColor("#555555")))
    return d


story.append(KeepTogether([brakes(), P("Figure 1. A scan runs only after the scope check, a typed APPROVE and a "
                                       "valid token (scope.py, gate.py, recon_server.py).", cap)]))
ev = [["Demonstration saved in the notebook", "Result"],
      ["Out-of-scope web calls (9 targets x 5 tools, e.g. scanme.nmap.org, 10.0.0.5:3000, [::1]:3000)", "45 refused, 0 connection attempts"],
      ["Out-of-scope service calls (10.0.0.5, 127.0.0.1:22 (macOS sshd), :6200 (vsftpd backdoor port), :445, a port of '25; rm -rf /', ...)", "14 refused, 0 connection attempts, 0 nmap launches"],
      ["Server, web tool: no token, forged token, out-of-scope host, token for another port, replayed token", "all 5 refused; the one valid token ran once"],
      ["Server, service tools: the same, plus a web port through a service tool and a token for another tool", "all 7 refused; the one valid token ran once"],
      ["Gate with a scripted operator: 'approve', 'yes', empty line, no keyboard, out-of-scope target", "no token issued in any case"],
      ["LIVE approved action: http_methods_cors_probe on Juice Shop", "a person typed APPROVE; it ran"],
      ["Web agent run", "10 scans proposed, 6 approved and run, 4 denied and not run"]]
if integ:
    ev.append(["Integrated agent run (both sides)", f"{len(i_scans)} scans proposed: {i_appr} approved, {i_den} denied, "
               f"{i_ref} refused as out of scope before anyone was asked"])
story.append(table(ev, [4.6 * inch, 2.5 * inch]))

# ------------------------------------------------------------------ 4 KB
story += [P("4. Knowledge bases: what we added and what it changed", h1),
          P("Grounding rose from <b>14 of 55 findings on the course knowledge bases to 55 of 55 on ours</b>, "
            "measured on the same scan each time."),
          Image(str(FIG / "coverage.png"), width=7.0 * inch, height=3.0 * inch),
          P("Figure 2. Findings grounded per knowledge-base state (results/coverage_before_after*.csv).", cap)]
story.append(P(
    "<b>What we added.</b> Partner B grew " + code("web_security_kb.md") + " from 10 to 23 entries; Partner A grew "
    + code("cve_knowledge_base.md") + " from 12 to 33. Every entry carries the finding-type id the scanners emit, "
    "a CWE (name read from MITRE), an OWASP Top 10:2021 category kept only where OWASP's own mapped-CWE list "
    "contains that CWE, the CVEs that apply, a severity for our lab, a fix, and source tags that resolve in "
    + code("SOURCES.md") + ". The course entries were kept with fields added; the before files are frozen in "
    + code("kb_baseline/") + "."))
story.append(P(
    "<b>How a finding is judged.</b> A finding is grounded only when the top retrieved entry (all-MiniLM-L6-v2, "
    "cosine similarity at least 0.40) is the entry for that finding's type. Otherwise it is a gap: no entry "
    "exists, or retrieval picked the wrong one."))
for g in ["<b>Course to v1.</b> The course files covered headers, cleartext HTTP, vsftpd, telnet and OpenSSH; "
          "41 of 55 findings had no entry at all.",
          "<b>v1 to v2, web.</b> DVWA's Server: Apache/2.4.25 banner retrieved the new Outdated Apache entry "
          "instead of version disclosure; retitling the disclosure entry around the scanner's own words fixed it.",
          "<b>v1 to v2, service.</b> Anonymous FTP login retrieved FTP without TLS; rewording the entry around "
          "'USER anonymous accepted, 230 Login successful' fixed it.",
          "<b>Corrections.</b> The course OpenSSH entry said CVE-2018-15473 affects versions 'before 7.7'; NVD says "
          "'through 7.7'. CVE-1999-0619 (telnet) and CVE-1999-0531 (SMTP VRFY) are rejected on NVD; our KB says not "
          "to cite them, and the scorer now flags a rejected CVE."]:
    story.append(P("&bull; " + g, ParagraphStyle("b2", parent=body, leftIndent=10, spaceAfter=2)))
story.append(P(
    "<b>Why the check tests the id, not only the score.</b> On the course service KB, 15 of 27 findings had a top "
    "hit above 0.40 for a different finding (" + code("results/naive_grounding_service.csv") + "). A RAG that "
    "trusted the top hit would have cited SambaCry (CVE-2017-7494, Samba 3.5.0 and later) for Samba 3.0.20, "
    "CVE-2012-2122 (MySQL 5.1 to 5.6) for MySQL 5.0, the ProFTPD 1.3.5 mod_copy CVE for ProFTPD 1.3.1, and "
    "Heartbleed for six TLS findings on OpenSSL 0.9.8. A small knowledge base does not make a model say 'I don't "
    "know'; it hands it a nearby wrong answer with a citation."))

# ------------------------------------------------------------------ 5 three approaches
story += [P("5. Chain vs retrieval vs agent", h1),
          P("<b>Retrieval is the approach we would sign a report with:</b> on identical inputs it removed every "
            "unverifiable CVE and fixed the classifications for about one cent more per run. The chain is fastest "
            "and cheapest but guesses in the most dangerous way; the agent is the only one that gathers its own "
            "evidence, and it costs the most and needs a person throughout. Stages 1 and 2 use the same frozen "
            "findings and the same paid model; only the prompt differs.")]
a = web_agent
rows5 = [["Measure", "Chain, web", "Chain, service", "Retrieval, web", "Retrieval, service", "Agent, web"],
         ["Findings in", "28", "27", "28", "27", "gathered itself"],
         ["CWE correct", "21/28", "21/27", "20/20 types (13/28 strict)", "27/27", "IDs copied from lookups"],
         ["Severity matches KB", "8/28", "10/27", "17/28", "27/27", "from lookups"],
         ["CVEs claimed / verified", "7 / 0", "6 / 4", "5 / 5", "11 / 11", "5 / 5"],
         ["Grounded in a source", "0", "0", "28/28", "27/27", "12 lookups it chose"],
         ["Tokens in / out", "1,820 / 2,615", "1,863 / 2,522", "7,291 / 2,519", "8,437 / 3,287",
          f"{a['input_tokens']:,} / {a['output_tokens']:,}"],
         ["Wall time", "21 s", "21 s", "23 s", "30 s", f"{a['seconds']:.0f} s (with human)"],
         ["Cost (Haiku list price)", "$0.015", "$0.014", "$0.020", "$0.025", "about $0.033"],
         ["Who picks the steps", "us", "us", "us", "us", "the model (6 of 10 approved)"]]
widths5 = [1.35 * inch, 0.9 * inch, 0.9 * inch, 1.2 * inch, 1.05 * inch, 1.7 * inch]
if integ:
    for r, v in zip(rows5, ["Agent, both sides", "gathered itself", "IDs copied from lookups", "from lookups",
                            "see its report", f"{len(i_look)} lookups it chose",
                            f"{integ['input_tokens']:,} / {integ['output_tokens']:,}",
                            f"{integ['seconds']:.0f} s (with human)", f"about ${i_cost:.3f}",
                            f"the model ({i_appr} of {len(i_scans)} approved)"]):
        r.append(v)
    widths5 = [1.2 * inch, 0.72 * inch, 0.78 * inch, 1.08 * inch, 0.92 * inch, 1.15 * inch, 1.25 * inch]
story.append(table(rows5, widths5))
story.append(Spacer(1, 5))
story.append(P(
    "<b>Groundedness.</b> From memory the model named 13 CVEs across both sides; 9 were not in our KB, and we could "
    "confirm none of those 9 for its finding (two Apache CVEs were plausible but unconfirmed). On the web side it "
    "gave a Tomcat CVE (CVE-2024-50379) and a log4js CVE (CVE-2022-21704) for Apache and PHP: real IDs, wrong "
    "products. On the service side it gave CVE-2010-4221 for ProFTPD 1.3.1, but NVD lists only 1.3.2 and 1.3.3. "
    "Every one passes an 'is it a real CVE' check, which is exactly why a format check is not verification. "
    "With retrieval, every CVE was the KB's verified one."))
story.append(P(
    "<b>Where each approach helped.</b> Memory did find one thing our KB lacked: CVE-2008-5161, which NVD lists for "
    "OpenSSH 4.7p1. It was attached to the wrong finding, but we verified it and added it to the KB text. "
    "Retrieval fixed what memory could not: service severity went from 10/27 to 27/27, because severity is a "
    "judgment about our lab that only the KB records. The agent was the only approach that adapted: when a person "
    "denied scans, it reported with what it had and listed what was not done."))
fm = ("<b>Failure modes.</b> The chain fails confidently, with wrong-version CVEs and inflated severity (it rated "
      "almost every service finding High or Critical). Retrieval fails quietly when the KB is thin or near-miss "
      "(Section 4), and has a format failure: on the web side the model merged duplicate findings into 20 items, so "
      "its strict per-finding score fell to 13/28 while every merged item was correct (20/20 by the entry it "
      "named). The agent's failure modes are instruction-following and routing. In the web run, told to propose "
      "the scanme.nmap.org call and let the gate decide, it decided scope itself and asked instead; it also sent "
      "the Apache banner to the service KB, which returned the wrong Apache 2.4.49 entry, before using the web KB's "
      "correct one.")
if integ:
    fm += (f" In the integrated run the out-of-scope proposals reached the gate and {i_ref} was refused before "
           "anyone was asked, which is the behaviour the brakes exist for.")
story.append(P(fm))
story.append(P(
    "<b>Effort and scaling.</b> The chain is one prompt, and its cost does not grow with knowledge. Retrieval's real "
    "cost is people, not tokens: every CVE's affected versions were checked on NVD before it entered the KB; its "
    "prompt grows by about 300 tokens per finding. The agent's cost grows with every turn and tool output, and with "
    "every approval a person must read."))
story.append(P(
    "<b>When to use each.</b> Chain: a first draft or an explanation for a person who will check it, never a report "
    "of record. Retrieval: the report of record, rerun whenever the scan or the KB changes. Agent: exploration of a "
    "lab whose scope is fixed in code, with a person at the keyboard, its findings then passed through the same "
    "retrieval check."))

# ------------------------------------------------------------------ 6 models
story += [P("6. Hosted model vs paid API", h1),
          P("<b>With retrieval, the self-hosted 14B model matched or beat the paid API on accuracy and kept our "
            "reconnaissance data on hardware we control; from memory it was far weaker, and it was several times "
            "slower.</b>"),
          P("<b>Setup and how accuracy was judged.</b> Both models received the byte-identical frozen messages at "
            "temperature 0 (the hosted model with a 16k context so Stage 2 is not truncated). One scorer, "
            + code("stages.score") + ", compares each answer with the knowledge base's verified mapping for that "
            "finding type: OWASP and CWE must be the entry's (or a listed alternative), severity must match, and each "
            "CVE is checked against the entry and then NVD (exists, rejected, or invented). Answers that merge "
            "findings are also scored by the KB entry they name.")]


def g(r, k):
    return r.get(k, "-") if r else "-"


def where(r):
    w = r["where"]
    return f"paid API ({r['model']})" if w == "paid API" else f"{r['model']}, " + w.replace("self-hosted (", "").rstrip(")")


def yn(v):
    return "yes" if str(v) == "True" else "no (recovered)" if str(v) == "False" else str(v)


rows6 = [["Run", "Where", "OWASP", "CWE", "Severity", "CVEs claimed / unverifiable", "Valid JSON", "Time", "Cost"]]
for r in web_cmp:
    rows6.append([f"Web, {r['stage'].replace('stage', 'Stage ')}", where(r), r["OWASP ok"], r["CWE ok"],
                  r["severity ="], " / ".join(r["CVEs claimed / unverified / invented"].split(" / ")[:2]), yn(r["valid JSON"]),
                  f"{float(r['seconds']):.0f} s", f"${float(r['cost USD']):.3f}" if float(r["cost USD"]) else "$0 (own GPU)"])
for r in svc_cmp:
    cl = r["CVEs claimed / unverifiable / invented / rejected"].split(" / ")
    rows6.append([f"Service, {r['stage'].replace('stage', 'Stage ')}", where(r), r["OWASP ok"], r["CWE ok"],
                  r["severity ="], f"{cl[0]} / {cl[1]}", yn(r["valid JSON"]), f"{float(r['seconds']):.0f} s",
                  f"${float(r['cost USD']):.3f}" if float(r["cost USD"]) else "$0 (own hardware)"])
story.append(table(rows6, [1.0 * inch, 1.45 * inch, 0.55 * inch, 0.55 * inch, 0.6 * inch, 0.95 * inch, 0.55 * inch,
                           0.5 * inch, 0.95 * inch], style=small, font=small))
story.append(Spacer(1, 5))
hs1, hs2 = svc_hosted.get("stage1"), svc_hosted.get("stage2")
svc_note = ""
if hs1 and hs2:
    svc_note = (f" On the service set the hosted model scored CWE {hs1['CWE ok']} from memory and {hs2['CWE ok']} with "
                f"retrieval (severity {hs1['severity =']} and {hs2['severity =']}), against the paid API's "
                f"{svc_api['stage1']['CWE ok']} and {svc_api['stage2']['CWE ok']}.")
story.append(P(
    "<b>What the numbers say.</b> From memory the 14B model knew far less on the web set (CWE 5/28) but invented "
    "nothing: it named no CVE at all, while the paid model named seven, none confirmable for its finding. With "
    "retrieval the gap closed: the hosted model scored 28/28, and the paid model was correct on every type but "
    "merged duplicates, so its strict score fell. The hosted model's web Stage 2 JSON was invalid (it copied a KB "
    "title with unescaped quotes); our scorer recovers the fields and reports it, but a strict parser would have "
    "dropped the whole report." + svc_note))
story.append(P(
    "<b>Time and cost.</b> The paid API answered each prompt in 21 to 30 s for 1.4 to 2.5 cents. The hosted model "
    "took 103 s and 215 s per web prompt on the T4, and a GPU we pay for by the hour (free on Colab, our own laptop "
    "for the service set). Its marginal cost per run is zero; its fixed cost is the hardware and the 9 GB download."))
story.append(P(
    "<b>Where our data went.</b> Everything sent to a model is in the two model_inputs files: lab addresses and "
    "ports, server banners and versions, header names, file names from the /ftp and /config listings, the DVWA "
    "database user, Samba share names, a certificate subject, and the telnet banner's default credentials "
    "(msfadmin/msfadmin, published for this training VM). The web set was frozen before we redacted cookie values, "
    "so it holds two throwaway lab session IDs. On the paid API these bytes leave the machine for Anthropic's "
    "servers under its retention terms; on the hosted model they stay on a Colab VM we control for the session, or "
    "on our own laptop."))
story.append(P(
    "<b>The practical tradeoff.</b> For a real client, banners, paths and credentials are reconnaissance data about "
    "that client. A self-hosted model with a good knowledge base gives the same grounded answers without sending "
    "them to a third party, at the price of minutes instead of seconds and a GPU to run. The paid API is the better "
    "choice for non-sensitive work, or when there is no knowledge base and fluency from memory matters more than "
    "control. Either way we would redact credentials and session tokens before any model sees the evidence."))

# ------------------------------------------------------------------ 7 modules
story += [P("7. Where the earlier modules show up", h1),
          P("Each earlier module taught one lesson, and each carries a part of this project.")]
story.append(table([
    ["Module (folder)", "What we learned there", "Where it is in the final project"],
    ["RAG from scratch (rag_project)", "The distance threshold decides whether a RAG refuses or makes things up (0.75 answered a question the documents never cover; 0.575 scored 8/8).",
     "kb.Retriever uses the same all-MiniLM-L6-v2 embeddings and a 0.40 similarity floor; below it the lookup tools return NO CONFIDENT MATCH and the finding is a gap."],
    ["LangChain (langchain_project)", "The same pipeline as a ChatPromptTemplate and an LCEL chain; where a splitter cuts changes what is found.",
     "Stages 1 and 2 are ChatPromptTemplate objects in stages.py; the KBs are split by entry heading, so each finding type is one retrievable unit."],
    ["LangGraph (langgraph_project)", "An agent's errors come in two kinds (missed and over-escalated), and context tools beat a longer word list.",
     "Stage 3 is a LangGraph-based agent whose context tools are the two KB lookups; we judge it on what it missed and what it overstated."],
    ["MCP (mcp_project)", "A server can be quietly wrong: the wrong-version answer is the dangerous one, and a vague KB entry brings it back.",
     "recon_server.py grew from that server; version-checked CVEs on NVD and the naive-retrieval table (SambaCry for Samba 3.0.20) are the same audit at lab scale."]],
    [1.45 * inch, 2.75 * inch, 2.9 * inch]))
story.append(Spacer(1, 5))
story.append(P("The thread through all four: an answer is only as good as the source it can be traced to, and the "
               "system should say 'gap' rather than fill one."))

# ------------------------------------------------------------------ 8 reflections
story += [P("8. Reflections on the ethics of automating this work", h1),
          P("<b>Dharmin Patel (Partner A, service side).</b> The most uncomfortable moment was connecting to port 1524 "
            "and getting a root prompt with no password. My scanner only read that prompt; one line of input would "
            "have been running commands as root. On a host I did not own, the same connection would be an intrusion, "
            "which is why the allowlist is the first line of every function and not a setting. The agent made the "
            "risk concrete: told to propose a scan of a host outside our lab, it once chose on its own not to. That "
            "was the right outcome reached the wrong way, because a system that decides scope by judgment can decide "
            "differently next time; the scope check has to be code. The second lesson was about trust in output. The "
            "model named CVE-2010-4221 for ProFTPD 1.3.1 with full confidence, and the ID is real, so a format check "
            "passes it. It does not apply to that version, and a report built on it would send a client to patch the "
            "wrong thing. Automating recon is defensible when the targets are fixed in code, a person approves every "
            "action, and every claim traces to a source someone checked. Without those three it is a fast way to be "
            "wrong at scale."),
          P("<b>Shamak Patel (Partner B, web side).</b> Web scanning feels harmless because it is 'just HTTP "
            "requests', but my content scanner pulled real files from DVWA: a readable php.ini and a setup page with "
            "a database reset button one click away. A scanner that follows links on its own could press that "
            "button. That is why my code follows redirects by hand and checks scope on every hop, and why the gate "
            "signs the exact arguments a person approved. I also saw how automation leaks data quietly: an early scan "
            "put DVWA's session cookie into the evidence that would have gone to a paid API, so the scanner now "
            "redacts cookie values. The chain run named seven CVEs from memory, two for the wrong product entirely, "
            "and all seven were real IDs. I am comfortable with AI writing the first draft of a security report. I am "
            "not comfortable with it deciding what to scan, or sending a client's banners to a third party, without "
            "a person and a policy in between.")]
story.append(Spacer(1, 6))
story.append(P("<b>Repository contents</b> (final_project/): README.md, final_project.ipynb (outputs saved), "
               "hosted_model_colab.ipynb, recon_server.py, web_scanners.py, service_scanners.py, scope.py, gate.py, "
               "agent.py, kb.py, stages.py, llm.py, web_security_kb.md, cve_knowledge_base.md, kb_baseline/, "
               "SOURCES.md, results/, CONTRIBUTIONS.md (signed by both partners).", small))


def footer(c, d):
    c.saveState()
    c.setFont("Helvetica", 7.5)
    c.setFillColor(colors.HexColor("#777777"))
    c.drawString(0.75 * inch, 0.5 * inch, "IT 7075 Final Project - Dharmin Patel and Shamak Patel")
    c.drawRightString(letter[0] - 0.75 * inch, 0.5 * inch, f"Page {d.page}")
    c.restoreState()


doc = SimpleDocTemplate(str(OUT), pagesize=letter, leftMargin=0.7 * inch, rightMargin=0.7 * inch,
                        topMargin=0.65 * inch, bottomMargin=0.75 * inch,
                        title="An AI Security Analyst for Our Own Lab", author="Dharmin Patel and Shamak Patel")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
from pypdf import PdfReader
print("pages:", len(PdfReader(str(OUT)).pages), "->", OUT)
