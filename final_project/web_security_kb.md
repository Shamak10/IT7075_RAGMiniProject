# Web security knowledge base (Partner B, web side)

Grown from the course's `web_security_kb.md` (10 entries, kept unchanged in
`kb_baseline/web_security_kb_course.md` for the before/after coverage measurement).
Every entry carries the finding-type `id` that the scanners in `web_scanners.py`
emit, an OWASP Top 10:2021 category and CWE (checked against OWASP's own CWE
mapping pages and MITRE), a severity for this lab, detection and remediation,
and source tags that resolve in `SOURCES.md`. `owasp_alt` / `cwe_alt` list other
mappings an analyst could defensibly give; the scorer accepts them.

Severity scale used here: High (direct compromise of data, accounts or
integrity is plausible), Medium (meaningful weakening, usually needs a second
step), Low (hardening gap or information leak), Info (good practice note).

## Cleartext HTTP without TLS
id: cleartext-http
status: course entry, fields added
owasp: A02:2021 Cryptographic Failures
cwe: CWE-319 Cleartext Transmission of Sensitive Information
cwe_alt: CWE-523
severity: Medium
sources: S2, S18, CWE-319
The site is served over `http://`, so credentials, session cookies and form data cross the
network in plaintext and can be read or changed by anyone on the path. In the lab both targets
are HTTP only; DVWA posts its login form over it. Detection: URL scheme is http and there is no
redirect to https. Remediation: serve everything over HTTPS with a valid certificate, redirect
HTTP to HTTPS, then add HSTS.

## Missing Strict-Transport-Security (HSTS) header
id: missing-hsts
status: course entry, fields added
owasp: A05:2021 Security Misconfiguration
owasp_alt: A02:2021
cwe: CWE-319 Cleartext Transmission of Sensitive Information
cwe_alt: CWE-523
severity: Low
sources: S4, S7, S8, CWE-319
HTTP Strict-Transport-Security tells browsers to contact the site only over HTTPS, which blocks
protocol-downgrade and SSL-stripping attacks. Without it an attacker on the network can push a
victim back to plaintext HTTP. Browsers ignore HSTS sent over plain HTTP, so on an HTTP-only
site the root problem is the missing TLS (see cleartext-http); severity is Low on its own.
Detection: no `Strict-Transport-Security` header. Remediation: once HTTPS works, send
`Strict-Transport-Security: max-age=31536000; includeSubDomains`.

## Missing Content-Security-Policy (CSP) header
id: missing-csp
status: course entry, fields added
owasp: A05:2021 Security Misconfiguration
owasp_alt: A03:2021
cwe: CWE-693 Protection Mechanism Failure
cwe_alt: CWE-1021
severity: Medium
sources: S4, S8, S9, CWE-693
A Content-Security-Policy limits where scripts, styles, frames and other resources may load
from, so injected markup cannot run attacker script. It is the main defence-in-depth control
against cross-site scripting (A03 Injection). Detection: no `Content-Security-Policy` header.
Remediation: start from `default-src 'self'; object-src 'none'; frame-ancestors 'none'`,
remove inline script, and tighten per page; roll out with `Content-Security-Policy-Report-Only`.

## Missing X-Frame-Options header (clickjacking)
id: missing-x-frame-options
status: course entry, fields added
owasp: A05:2021 Security Misconfiguration
owasp_alt: A04:2021
cwe: CWE-1021 Improper Restriction of Rendered UI Layers or Frames
cwe_alt: CWE-693
severity: Medium
sources: S4, S3, S10, CWE-1021
Without `X-Frame-Options` or a CSP `frame-ancestors` directive the page can be loaded inside an
attacker's invisible iframe, and a logged-in victim can be tricked into clicking its controls
(clickjacking). OWASP's own CWE mapping puts CWE-1021 under A04 Insecure Design; the course
files file it under A05. Detection: no `X-Frame-Options` and no `frame-ancestors`.
Remediation: `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`), plus
`X-Frame-Options: DENY` for older browsers.

## Missing X-Content-Type-Options header (MIME sniffing)
id: missing-x-content-type-options
status: course entry, fields added
owasp: A05:2021 Security Misconfiguration
cwe: CWE-693 Protection Mechanism Failure
severity: Low
sources: S4, S7, S8, CWE-693
Without `X-Content-Type-Options: nosniff` a browser may guess a response's type from its
content and, for example, run an uploaded text file as script. Detection: header absent.
Remediation: send `X-Content-Type-Options: nosniff` on every response and set correct
`Content-Type` values.

## Missing Referrer-Policy header
id: missing-referrer-policy
status: NEW (no course entry; every lab response lacked it)
owasp: A05:2021 Security Misconfiguration
owasp_alt: A01:2021
cwe: CWE-200 Exposure of Sensitive Information to an Unauthorized Actor
severity: Info
sources: S8, S25, CWE-200
Referrer-Policy controls how much of the current URL a browser sends in the `Referer` header
to other sites. Tokens or IDs in URLs can leak to third parties. Modern browsers already default
to `strict-origin-when-cross-origin` when the header is absent, so this is a hardening note.
Detection: no `Referrer-Policy` header. Remediation: send
`Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`) and keep secrets out of URLs.

## Server header or X-Powered-By header discloses software version
id: server-version-disclosure, technology-disclosure
status: course entry, fields added; title reworded in v2 (retrieval fix)
owasp: A05:2021 Security Misconfiguration
owasp_alt: A01:2021
cwe: CWE-497 Exposure of Sensitive System Information to an Unauthorized Control Sphere
cwe_alt: CWE-200
severity: Low
sources: S4, S1, S14, S24, CWE-497
Headers such as `Server`, `X-Powered-By`, `X-AspNet-Version` or a generator meta tag reveal the
exact server, language or framework version, so an attacker can go straight to version-specific
exploits. In the lab DVWA answers `Server: Apache/2.4.25 (Debian)`. Detection: a version string
in those headers. Remediation: Apache `ServerTokens Prod` and `ServerSignature Off`, nginx
`server_tokens off`, PHP `expose_php = Off`, Express `app.disable('x-powered-by')`.

## Outdated Apache HTTP Server 2.4.25
id: outdated-apache-httpd
status: NEW (no course entry; observed on DVWA)
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-1104 Use of Unmaintained Third Party Components
cves: CVE-2017-3167, CVE-2017-7679, CVE-2017-7668, CVE-2017-9798, CVE-2019-0211
severity: High
sources: S5, S21, S20, CWE-1104
Apache httpd 2.4.25 (December 2016) is many releases behind the maintained 2.4 line. NVD lists,
among others: CVE-2017-3167 (CVSS 9.8, authentication bypass via ap_get_basic_auth_pw, 2.4.x
before 2.4.26), CVE-2017-7679 (CVSS 9.8, mod_mime buffer over-read, before 2.4.26),
CVE-2017-7668 (CVSS 7.5, ap_find_token over-read introduced in 2.4.24), CVE-2017-9798
(CVSS 7.5, "Optionsbleed", through 2.4.27) and CVE-2019-0211 (CVSS 7.8, local privilege
escalation, 2.4.17 to 2.4.38). Caveat: the banner says "(Debian)", and distributions backport
fixes without changing the version string, so a banner match is a lead to verify against the
package changelog, not proof. Detection: `Server: Apache/2.4.x` below the maintained release.
Remediation: upgrade to the current 2.4 release (or the distribution's patched package), and
hide the version banner.

## Outdated PHP (end of life)
id: outdated-php
status: course entry, extended for PHP 7.0
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-1104 Use of Unmaintained Third Party Components
severity: High
sources: S5, S22, CWE-1104
PHP branches stop receiving security fixes at end of life: 5.6 and 7.0 ended in 2018-2019, and
8.1 ended on 2025-12-31. The lab's DVWA setup page reports PHP 7.0.30, unpatched for years, so
any interpreter or extension CVE published since is open. Detection: `X-Powered-By: PHP/x` or a
version shown on a setup/phpinfo page. Remediation: move to a supported PHP release (8.2 or
newer as of late 2026), and remove pages that print the version.

## Session cookie without HttpOnly
id: cookie-missing-httponly
status: NEW (no course entry; observed on DVWA)
owasp: A05:2021 Security Misconfiguration
cwe: CWE-1004 Sensitive Cookie Without 'HttpOnly' Flag
cwe_alt: CWE-614
severity: Medium
sources: S4, S11, CWE-1004
A cookie set without `HttpOnly` can be read by JavaScript, so any cross-site scripting flaw turns
into session theft. DVWA sets `PHPSESSID` and `security` without it. Detection: `Set-Cookie`
without the HttpOnly attribute. Remediation: `session.cookie_httponly = 1` in PHP (or the
framework's equivalent), and set `Secure` once the site is on HTTPS.

## Session cookie without SameSite
id: cookie-missing-samesite
status: NEW (no course entry; observed on DVWA)
owasp: A01:2021 Broken Access Control
cwe: CWE-1275 Sensitive Cookie with Improper SameSite Attribute
cwe_alt: CWE-352
severity: Low
sources: S1, S11, CWE-1275
Without a `SameSite` attribute the cookie's cross-site behaviour depends on the browser default
(Lax in current Chrome and Edge, not in every browser), which weakens protection against
cross-site request forgery. OWASP maps CWE-1275 to A01. Detection: `Set-Cookie` without
SameSite. Remediation: `SameSite=Lax` (or `Strict` for session cookies), plus anti-CSRF tokens.

## Permissive CORS (any origin allowed)
id: cors-wildcard
status: NEW (no course entry; observed on Juice Shop)
owasp: A05:2021 Security Misconfiguration
cwe: CWE-942 Permissive Cross-domain Security Policy with Untrusted Domains
severity: Medium
sources: S4, S17, CWE-942
`Access-Control-Allow-Origin: *` (or an origin echoed back from the request) lets scripts on any
website read the application's responses. Juice Shop answers `*` and its preflight allows
PUT, PATCH and DELETE. Browsers refuse `*` together with credentials, which limits the impact
for cookie sessions, but bearer-token APIs and anything readable without login are exposed.
Detection: send a foreign `Origin` and read the `Access-Control-Allow-Origin` reply.
Remediation: an explicit allowlist of trusted origins, never reflect arbitrary origins, and
limit allowed methods.

## TRACE method enabled (cross-site tracing)
id: trace-enabled
status: NEW (scanner capability; not observed in this lab)
owasp: A05:2021 Security Misconfiguration
cwe: CWE-693 Protection Mechanism Failure
severity: Low
sources: S4, S15, CWE-693
If the server answers TRACE by echoing the request, a script could read headers it should not
see (cross-site tracing). The probe sends a marker header and reports TRACE only if the marker
is echoed; both lab targets did not (Juice Shop returns its normal page, DVWA returns 405).
Remediation: Apache `TraceEnable off`; allow only the methods the application needs.

## Directory listing enabled ("Index of" page lists the files in a folder)
id: directory-listing
status: NEW (no course entry; observed on both targets); title reworded in v2 (retrieval fix)
owasp: A01:2021 Broken Access Control
owasp_alt: A05:2021
cwe: CWE-548 Exposure of Information Through Directory Listing
cwe_alt: CWE-552
severity: Medium
sources: S1, S13, S28, CWE-548
The web server returns an automatic index of a directory, so anyone can see and request every
file in it. In the lab: Juice Shop `/ftp/` and DVWA `/config/` (lists `config.inc.php` and the
`.dist` template) and `/docs/`. Detection: an "Index of" or "listing directory" page.
Remediation: Apache `Options -Indexes`, Express: remove `serve-index`, and move files that are
not meant to be public out of the web root.

## Backup and sensitive files exposed
id: backup-file-exposed
status: NEW (no course entry; observed on Juice Shop)
owasp: A01:2021 Broken Access Control
owasp_alt: A05:2021
cwe: CWE-530 Exposure of Backup File to an Unauthorized Control Sphere
cwe_alt: CWE-552, CWE-538
severity: High
sources: S1, CWE-530, CWE-552
Backup copies (`.bak`, `.old`, `.swp`), database dumps and password vaults left in a web
directory can reveal source, dependencies, secrets or credentials. Juice Shop's `/ftp/` lists
`package.json.bak`, `package-lock.json.bak`, `coupons_2013.md.bak` and `incident-support.kdbx`
(a KeePass database). The scanner reported the names only and downloaded nothing. Detection:
backup or vault extensions in a listing or at guessed paths. Remediation: delete them from the
server, keep backups outside the web root, and deny those extensions in the server config.

## Sensitive configuration file readable
id: sensitive-file-exposed
status: NEW (no course entry; observed on DVWA)
owasp: A01:2021 Broken Access Control
owasp_alt: A05:2021
cwe: CWE-552 Files or Directories Accessible to External Parties
cwe_alt: CWE-538, CWE-200
severity: Medium
sources: S1, S28, CWE-552
Configuration files served as plain text show how the application is set up. DVWA serves
`/php.ini`, which shows `allow_url_include on` and `allow_url_fopen on`, settings that make
remote file inclusion possible. `.env`, `.git/` and `phpinfo.php` are the same class. Detection:
200 response with the file's contents at a known path. Remediation: keep config outside the web
root and deny `*.ini`, `.env` and `.git` in the server configuration.

## Unauthenticated setup or install page
id: exposed-setup-page
status: NEW (no course entry; observed on DVWA)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A05:2021
cwe: CWE-306 Missing Authentication for Critical Functionality
cwe_alt: CWE-200
severity: High
sources: S6, S4, CWE-306
A setup or installer page left reachable without login exposes a critical function. DVWA's
`/setup.php` is reachable without a session, shows the PHP version, database user and writable
folders, and offers a "Create / Reset Database" button, so anyone can wipe the application's
data. The scanner only read the page; it did not press the button. Detection: 200 on
setup/install pages without a session. Remediation: delete installers after setup, or put them
behind authentication and an IP restriction.

## Prometheus metrics endpoint exposed
id: metrics-exposed
status: NEW (no course entry; observed on Juice Shop)
owasp: A01:2021 Broken Access Control
owasp_alt: A05:2021
cwe: CWE-200 Exposure of Sensitive Information to an Unauthorized Actor
cwe_alt: CWE-497
severity: Medium
sources: S1, S23, CWE-200
`/metrics` returns the application's Prometheus metrics to anyone: process and runtime details,
request counts per route, and application counters (Juice Shop exposes 51 metric families,
including `juiceshop_version_info`, registered users, orders placed and total wallet balance). This maps the application and leaks business data.
Prometheus's own security model assumes untrusted users cannot reach these endpoints.
Detection: `/metrics` returns the exposition format (`# TYPE` lines) without credentials.
Remediation: serve metrics on an internal port or behind authentication, and restrict by network.

## API documentation exposed
id: api-docs-exposed
status: NEW (no course entry; observed on Juice Shop)
owasp: A05:2021 Security Misconfiguration
owasp_alt: A01:2021
cwe: CWE-200 Exposure of Sensitive Information to an Unauthorized Actor
severity: Low
sources: S4, S27, CWE-200
Public Swagger/OpenAPI documentation (`/api-docs/`) lists endpoints, parameters and models,
which speeds up an attacker's mapping of the API; OWASP's API Security Top 10 treats an
unmanaged API inventory as a risk (API9:2023). Detection: Swagger UI or an OpenAPI document at a
known path. Remediation: publish docs only on internal or authenticated hosts, and make sure
every documented endpoint enforces authorization.

## Verbose error messages and stack traces
id: verbose-error
status: NEW (no course entry; observed on Juice Shop)
owasp: A04:2021 Insecure Design
owasp_alt: A05:2021
cwe: CWE-209 Generation of Error Message Containing Sensitive Information
severity: Low
sources: S3, S12, S24, CWE-209
Unhandled errors that return a stack trace reveal internal file paths, framework versions and
code structure. Juice Shop answers an unknown `/rest/` or `/api/` path with a 500 page that
names "Express ^4.22.1" and shows paths such as `/juice-shop/build/routes/angular.js:18`.
OWASP maps CWE-209 to A04. Detection: request a path that does not exist and look for
stack-trace signatures. Remediation: a global error handler that logs details server-side and
returns a generic message; run Node with `NODE_ENV=production`.

## Directory and resource exposure via robots.txt
id: robots-disclosure
status: course entry, fields added; lab example trimmed in v2 (retrieval fix)
owasp: A05:2021 Security Misconfiguration
owasp_alt: A01:2021
cwe: CWE-200 Exposure of Sensitive Information to an Unauthorized Actor
severity: Low
sources: S4, S13, CWE-200
A `robots.txt` that lists `Disallow` paths advertises them to attackers, who read it precisely
to find admin pages or backups. Juice Shop's robots.txt names one such path. Detection: fetch `/robots.txt` and review the paths. Remediation: never
rely on robots.txt for protection; protect sensitive paths with authentication and remove them.

## SQL Injection
id: sql-injection
status: course entry, fields added (not tested: recon-only toolkit)
owasp: A03:2021 Injection
cwe: CWE-89 Improper Neutralization of Special Elements used in an SQL Command
severity: High
sources: S29, CWE-89
User input concatenated into SQL lets an attacker change the query: read or modify the
database, or bypass login. Both lab applications are known to contain SQL injection, but
confirming it means sending attack payloads, which this recon-only toolkit does not do, so it is
a named gap rather than a finding. Remediation: parameterized queries / prepared statements and
least-privilege database accounts.

## Cross-Site Scripting (XSS)
id: xss
status: course entry, fields added (not tested: recon-only toolkit)
owasp: A03:2021 Injection
cwe: CWE-79 Improper Neutralization of Input During Web Page Generation
severity: High
sources: S30, CWE-79
Input echoed into a page without output encoding lets an attacker run script in other users'
browsers. Known to exist in both lab apps; not probed for the same reason as SQL injection.
Remediation: context-aware output encoding, input validation, and a strict CSP.
