# Sources

Every tag used in `web_security_kb.md` resolves here. All links were opened and
checked on 2026-11-30: each returned HTTP 200 with the expected page title. The
OWASP-to-CWE mappings were read from OWASP's own "List of Mapped CWEs" on each
Top 10:2021 page. CWE names were read from MITRE (CWE 5.0). CVE scores and
affected versions were read from the NVD API 2.0.

## Web side (Partner B)

| Tag | Source | Used for |
|---|---|---|
| S1 | OWASP Top 10:2021 A01 Broken Access Control: https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/ | CWE-200, 497, 548, 552, 538, 1275 are mapped here |
| S2 | OWASP Top 10:2021 A02 Cryptographic Failures: https://owasp.org/Top10/2021/A02_2021-Cryptographic_Failures/ | CWE-319, 523 |
| S3 | OWASP Top 10:2021 A04 Insecure Design: https://owasp.org/Top10/2021/A04_2021-Insecure_Design/ | CWE-209, 1021 |
| S4 | OWASP Top 10:2021 A05 Security Misconfiguration: https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/ | CWE-1004, 614, 942, 16 |
| S5 | OWASP Top 10:2021 A06 Vulnerable and Outdated Components: https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/ | CWE-1104 |
| S6 | OWASP Top 10:2021 A07 Identification and Authentication Failures: https://owasp.org/Top10/2021/A07_2021-Identification_and_Authentication_Failures/ | CWE-306 |
| S7 | OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/ | header recommendations |
| S8 | OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html | HSTS, CSP, XFO, XCTO, Referrer-Policy values |
| S9 | OWASP Content Security Policy Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html | CSP fix |
| S10 | OWASP Clickjacking Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html | frame-ancestors / XFO fix |
| S11 | OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html | HttpOnly, SameSite, Secure cookies |
| S12 | OWASP Error Handling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html | generic error pages |
| S13 | RFC 9309 Robots Exclusion Protocol: https://www.rfc-editor.org/rfc/rfc9309.html | robots.txt is not access control |
| S14 | Apache httpd `ServerTokens`: https://httpd.apache.org/docs/2.4/mod/core.html#servertokens | hiding the version banner |
| S15 | Apache httpd `TraceEnable`: https://httpd.apache.org/docs/2.4/mod/core.html#traceenable | disabling TRACE |
| S17 | OWASP HTML5 Security Cheat Sheet (CORS section): https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html | wildcard `Access-Control-Allow-Origin` |
| S18 | OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html | serving over TLS |
| S20 | NVD entries: https://nvd.nist.gov/vuln/detail/CVE-2017-3167 , https://nvd.nist.gov/vuln/detail/CVE-2017-7679 , https://nvd.nist.gov/vuln/detail/CVE-2017-7668 , https://nvd.nist.gov/vuln/detail/CVE-2017-9798 , https://nvd.nist.gov/vuln/detail/CVE-2019-0211 | Apache 2.4.25 CVEs (CVSS 9.8, 9.8, 7.5, 7.5, 7.8) |
| S21 | Apache HTTP Server 2.4 vulnerabilities: https://httpd.apache.org/security/vulnerabilities_24.html | fixed-in versions |
| S22 | PHP supported versions: https://www.php.net/supported-versions.php and unsupported branches: https://www.php.net/eol.php | PHP 7.0 and 8.1 end of life |
| S23 | Prometheus security model: https://prometheus.io/docs/operating/security/ | metrics endpoints are not meant for untrusted users |
| S24 | Express production security best practices: https://expressjs.com/en/advanced/best-practice-security.html | `x-powered-by`, error handling |
| S25 | MDN Referrer-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy | browser default `strict-origin-when-cross-origin` |
| S27 | OWASP API Security Top 10 API9:2023 Improper Inventory Management: https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/ | exposed API docs |
| S28 | Apache httpd `Options` directive (`-Indexes`): https://httpd.apache.org/docs/2.4/mod/core.html#options | turning off directory listing |
| S29 | OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html | SQL injection (course entry) |
| S30 | OWASP XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html | XSS (course entry) |

CWE tags point to `https://cwe.mitre.org/data/definitions/<number>.html`:
CWE-79, CWE-89, CWE-200, CWE-209, CWE-306, CWE-319, CWE-352, CWE-497, CWE-523,
CWE-530, CWE-538, CWE-548, CWE-552, CWE-614, CWE-693, CWE-942, CWE-1004,
CWE-1021, CWE-1104, CWE-1275.

Lab targets: OWASP Juice Shop https://owasp.org/www-project-juice-shop/ (image
`bkimminich/juice-shop`, version 20.5.0) and DVWA https://github.com/digininja/DVWA
(image `vulnerables/web-dvwa`, Apache 2.4.25, PHP 7.0.30).

## Service side (Partner A)

`cve_knowledge_base.md` is still the unchanged course file. Partner A adds their
sources here.
