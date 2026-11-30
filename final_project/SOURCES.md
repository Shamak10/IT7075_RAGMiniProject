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

Every tag used in `cve_knowledge_base.md` resolves here. All links were opened and
checked on 2026-11-30 (HTTP 200 and the expected page; NVD detail pages are a
JavaScript app, so their content was read from the NVD API 2.0 instead). For every
CVE we read NVD's description, CWE, CVSS and affected-configuration list, and kept
the CVE only if the version the lab runs is inside that list. CWE names were read
from MITRE's CWE API. OWASP categories were kept only where OWASP's "List of Mapped
CWEs" on that Top 10:2021 page contains the CWE (S1, S2, S4, S5, S6 above, plus
SV36 and SV37).

| Tag | Source | Used for |
|---|---|---|
| SV1 | Rapid7, Metasploitable 2 Exploitability Guide: https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/ | what each Metasploitable service is (ingreslock shell, distcc, UnrealIRCd, Samba, vsftpd, the msfadmin account) |
| SV2 | NVD CVE-2011-2523: https://nvd.nist.gov/vuln/detail/CVE-2011-2523 | vsftpd 2.3.4 backdoor (CVSS 3.1 9.8, CWE-78; CPE vsftpd 2.3.4) |
| SV3 | NVD CVE-2018-15473: https://nvd.nist.gov/vuln/detail/CVE-2018-15473 | OpenSSH user enumeration, "through 7.7" (CVSS 3.1 5.3) |
| SV4 | OpenSSH 7.8 release notes: https://www.openssh.com/txt/release-7.8 | the fix release for CVE-2018-15473 |
| SV5 | NVD CVE-2021-41773: https://nvd.nist.gov/vuln/detail/CVE-2021-41773 and Apache httpd 2.4 vulnerabilities: https://httpd.apache.org/security/vulnerabilities_24.html | course entry (CWE-22, CVSS 9.8) |
| SV6 | NVD CVE-2021-44228: https://nvd.nist.gov/vuln/detail/CVE-2021-44228 and Apache Log4j security: https://logging.apache.org/log4j/2.x/security.html | course entry (CWE-917, CVSS 10.0) |
| SV7 | Samba advisory CVE-2017-7494: https://www.samba.org/samba/security/CVE-2017-7494.html and NVD: https://nvd.nist.gov/vuln/detail/CVE-2017-7494 | course entry; affected range starts at 3.5.0 (CWE-94) |
| SV8 | Microsoft Security Bulletin MS17-010: https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010 and NVD CVE-2017-0144: https://nvd.nist.gov/vuln/detail/CVE-2017-0144 | course entry (Windows SMBv1) |
| SV9 | NVD CVE-2015-3306: https://nvd.nist.gov/vuln/detail/CVE-2015-3306 | course entry, ProFTPD 1.3.5 mod_copy (CWE-284) |
| SV10 | Heartbleed: https://heartbleed.com/ and NVD CVE-2014-0160: https://nvd.nist.gov/vuln/detail/CVE-2014-0160 | course entry, OpenSSL 1.0.1 to 1.0.1f (CWE-125) |
| SV11 | NVD CVE-2012-2122: https://nvd.nist.gov/vuln/detail/CVE-2012-2122 | course entry; range is MySQL 5.1 to 5.6, so not MySQL 5.0 |
| SV12 | Redis security: https://redis.io/docs/latest/operate/oss_and_stack/management/security/ | course entry, protected mode and auth |
| SV13 | NVD CVE-2012-1823: https://nvd.nist.gov/vuln/detail/CVE-2012-1823 | course entry (CWE-77) |
| SV14 | OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html | encrypting logins in transit; certificate and protocol guidance |
| SV15 | NVD CVE-2008-4242: https://nvd.nist.gov/vuln/detail/CVE-2008-4242 and CVE-2011-4130: https://nvd.nist.gov/vuln/detail/CVE-2011-4130 | ProFTPD 1.3.1 (CPE lists 1.3.1; and "before 1.3.3g") |
| SV16 | endoflife.date, MySQL: https://endoflife.date/mysql and NVD CVE-2009-2446: https://nvd.nist.gov/vuln/detail/CVE-2009-2446 | MySQL 5.0 unsupported (last 5.0.96); CPE lists 5.0.51a |
| SV17 | PostgreSQL versioning policy: https://www.postgresql.org/support/versioning/ , https://endoflife.date/postgresql , NVD CVE-2010-1447: https://nvd.nist.gov/vuln/detail/CVE-2010-1447 and CVE-2009-3229: https://nvd.nist.gov/vuln/detail/CVE-2009-3229 | PostgreSQL 8.3 end of life; CPEs list 8.3 to 8.3.7 |
| SV18 | NVD CVE-2004-2687: https://nvd.nist.gov/vuln/detail/CVE-2004-2687 | distcc without access restriction (CVSS 2.0 9.3) |
| SV19 | distcc security notes: https://www.distcc.org/security.html | `--allow`, ssh mode |
| SV20 | UnrealIRCd advisory 2010-06-12: https://www.unrealircd.org/txt/unrealsecadvisory.20100612.txt and NVD CVE-2010-2075: https://nvd.nist.gov/vuln/detail/CVE-2010-2075 | the trojaned 3.2.8.1 release |
| SV21 | CISA Secure by Design Pledge: https://www.cisa.gov/securebydesign/pledge | eliminating default passwords |
| SV22 | RFC 6143, The Remote Framebuffer Protocol: https://www.rfc-editor.org/rfc/rfc6143.html | RFB 3.3 security types; VNC Authentication (DES, 8-character password) |
| SV23 | NVD CVE-1999-0497: https://nvd.nist.gov/vuln/detail/CVE-1999-0497 | "Anonymous FTP is enabled" (status Modified, not rejected) |
| SV24 | vsftpd.conf manual: https://security.appspot.com/vsftpd/vsftpd_conf.html | `anonymous_enable`, `ssl_enable`, `force_local_logins_ssl` |
| SV25 | RFC 4217, Securing FTP with TLS: https://www.rfc-editor.org/rfc/rfc4217.html and ProFTPD mod_tls: http://www.proftpd.org/docs/howto/TLS.html | `AUTH TLS` and FTPS |
| SV26 | smb.conf manual: https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html | `restrict anonymous`, `map to guest`, `guest ok`, `server signing` |
| SV27 | Samba advisory CVE-2007-2447: https://www.samba.org/samba/security/CVE-2007-2447.html | "username map script" injection, fixed in 3.0.25 |
| SV28 | NVD CVE-2007-2447: https://nvd.nist.gov/vuln/detail/CVE-2007-2447 | Samba 3.0.0 to 3.0.25rc3 (CPE lists 3.0.20; CVSS 2.0 6.0) |
| SV29 | Postfix postconf(5), `disable_vrfy_command`: http://www.postfix.org/postconf.5.html#disable_vrfy_command | turning off VRFY |
| SV30 | NIST SP 800-52 Rev. 2: https://csrc.nist.gov/pubs/sp/800/52/r2/final | TLS 1.2+ required, certificates |
| SV31 | RFC 8996, Deprecating TLS 1.0 and TLS 1.1: https://www.rfc-editor.org/rfc/rfc8996.html | TLS 1.0 is deprecated |
| SV32 | Sweet32: https://sweet32.info/ and NVD CVE-2016-2183: https://nvd.nist.gov/vuln/detail/CVE-2016-2183 | 64-bit block ciphers (3DES) |
| SV33 | NIST SP 800-131A Rev. 2: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final | RSA keys under 2048 bits disallowed for signatures |
| SV34 | NVD CVE-1999-0619: https://nvd.nist.gov/vuln/detail/CVE-1999-0619 and CVE-1999-0531: https://nvd.nist.gov/vuln/detail/CVE-1999-0531 | both REJECTED ("DO NOT USE THIS CANDIDATE NUMBER"); not cited |
| SV35 | NVD CVE-2008-5161: https://nvd.nist.gov/vuln/detail/CVE-2008-5161 | SSH CBC plaintext recovery; CPE lists OpenSSH 4.7p1 (named by the Stage 1 model, verified by us) |
| SV36 | OWASP Top 10:2021 A03 Injection: https://owasp.org/Top10/2021/A03_2021-Injection/ | CWE-77, 78, 94, 917 are mapped here |
| SV37 | OWASP Top 10:2021 A08 Software and Data Integrity Failures: https://owasp.org/Top10/2021/A08_2021-Software_and_Data_Integrity_Failures/ | CWE-345, 494 (the backdoored-download alternatives) |

Checked but deliberately NOT cited: CVE-2008-0226 (yaSSL; NVD's CPE list does not include
MySQL 5.0.51a), CVE-2010-4221 (ProFTPD Telnet IAC overflow; NVD's CPE list starts at 1.3.2),
CVE-2008-0166 (Debian weak keys; cannot be confirmed from a banner).

CWE tags (service side) point to `https://cwe.mitre.org/data/definitions/<number>.html`:
CWE-22, CWE-77, CWE-78, CWE-94, CWE-125, CWE-203, CWE-204, CWE-284, CWE-287,
CWE-295, CWE-300, CWE-306, CWE-319, CWE-324, CWE-326, CWE-327, CWE-506, CWE-521,
CWE-732, CWE-912, CWE-917, CWE-1104, CWE-1392.

Lab target: Metasploitable 2 https://docs.rapid7.com/metasploit/metasploitable-2/ as the
Docker image `tleemcjr/metasploitable2` (linux/amd64; vsftpd 2.3.4, OpenSSH 4.7p1, Samba
3.0.20, Postfix, ProFTPD 1.3.1, MySQL 5.0.51a, PostgreSQL 8.3, distcc, UnrealIRCd 3.2.8.1).
