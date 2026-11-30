# Service CVE knowledge base (Partner A, service side)

Grown from the course's `cve_knowledge_base.md` (12 entries, kept unchanged in
`kb_baseline/cve_knowledge_base_course.md` for the before/after coverage measurement). Every entry
carries the finding-type `id` that `service_scanners.py` emits, the CVEs that apply (read from the
NVD API 2.0 on 2026-11-30, each kept only if the version the lab runs is in NVD's affected list),
a CWE (names from MITRE's CWE API), an OWASP Top 10:2021 category (only where OWASP's "List of
Mapped CWEs" contains that CWE), a severity for this lab, a fix, and source tags that resolve in
`SOURCES.md`. `owasp_alt` / `cwe_alt` are other defensible mappings; the scorer accepts them.

Severity: Critical (unauthenticated remote code execution or a root shell), High (compromise is
likely), Medium (meaningful weakening, usually needs a second step), Low (hardening gap or leak).

Two CVE numbers often quoted for these findings are REJECTED on NVD and must not be cited:
CVE-1999-0619 ("the Telnet service is running") and CVE-1999-0531 ("an SMTP service supports
EXPN, VRFY ..."). Findings without an applicable CVE are grounded by a CWE and a vendor source.

## vsftpd 2.3.4 backdoored release
id: vsftpd-234-backdoor
status: course entry, fields added
owasp: A06:2021 Vulnerable and Outdated Components
owasp_alt: A08:2021
cwe: CWE-506 Embedded Malicious Code
cwe_alt: CWE-78, CWE-494, CWE-1104
cves: CVE-2011-2523
severity: Critical
sources: SV1, SV2, CWE-506
The vsftpd 2.3.4 FTP server (commonly seen on port 21) shipped with a malicious backdoor
introduced into the source distribution. Connecting with a username ending in ":)" opens a
command shell on TCP port 6200, granting remote command execution as root. Tracked as
CVE-2011-2523 (NVD CVSS 3.1 9.8: "vsftpd 2.3.4 downloaded between 20110630 and 20110703
contains a backdoor"). In the lab nmap -sV reports `vsftpd 2.3.4` on port 21. Detection: the
version string alone; we do not trigger the backdoor. Remediation: upgrade to a clean,
vendor-verified vsftpd build and verify package checksums and signatures; never run software
from unverified mirrors.

## OpenSSH 7.7 and older: username enumeration (course entry: OpenSSH 7.2p2)
id: openssh-user-enum
status: course entry, retitled and corrected
owasp: A06:2021 Vulnerable and Outdated Components
owasp_alt: A07:2021
cwe: CWE-1104 Use of Unmaintained Third Party Components
cwe_alt: CWE-203, CWE-362
cves: CVE-2018-15473
severity: Medium
sources: SV3, SV4, SV35, CWE-203
OpenSSH through 7.7 (the course entry said "before 7.7"; NVD says "through 7.7", fixed in 7.8)
is affected by a username enumeration weakness, CVE-2018-15473 (NVD CVSS 3.1 5.3). By sending
a malformed public-key authentication request, an attacker learns which usernames exist,
which aids password guessing. The lab runs `OpenSSH 4.7p1 Debian 8ubuntu1` (an Ubuntu 8.04
build, also in the era of the Debian weak-key bug CVE-2008-0166, which a banner cannot
confirm). For 4.7p1 specifically NVD also lists CVE-2008-5161 (CBC-mode plaintext recovery,
CVSS 3.1 3.7): a different, version-specific weakness, which the Stage 1 model named from memory and
we verified; it is kept out of the `cves` line because this entry covers every release up to 7.7.
Remediation: upgrade OpenSSH to 7.8 or later, enforce key-based authentication, prefer CTR/GCM
ciphers, and rate-limit authentication attempts with fail2ban.

## Apache httpd 2.4.49
id: apache-path-traversal
status: course entry, fields added (not observed in this lab)
owasp: A01:2021 Broken Access Control
cwe: CWE-22 Improper Limitation of a Pathname to a Restricted Directory
cves: CVE-2021-41773
severity: Critical
sources: SV5, CWE-22
Apache HTTP Server 2.4.49 (port 80/443) contains a path-traversal flaw, CVE-2021-41773. A
crafted URL using encoded "../" sequences can read files outside the document root, and when
mod_cgi is enabled it escalates to remote code execution. Remediation: upgrade to Apache
2.4.51 or later, and ensure "require all denied" is set on the filesystem root.

## Apache Log4j 2.14
id: log4shell
status: course entry, fields added (not observed in this lab)
owasp: A06:2021 Vulnerable and Outdated Components
owasp_alt: A03:2021
cwe: CWE-917 Improper Neutralization of Special Elements used in an Expression Language Statement
cwe_alt: CWE-20, CWE-502
cves: CVE-2021-44228
severity: Critical
sources: SV6, CWE-917
Applications using Apache Log4j 2 versions 2.0-beta9 through 2.14.1 are vulnerable to
Log4Shell, CVE-2021-44228. If attacker-controlled text is logged, a JNDI lookup string such as
"${jndi:ldap://...}" makes the server fetch and execute remote code. Remediation: upgrade Log4j
to 2.17.1 or later and block outbound LDAP/RMI from servers.

## Samba 3.5.0 to 4.6.4 "SambaCry" writable-share code execution
id: samba-sambacry
status: course entry, fields added (not observed: the lab runs Samba 3.0.20, outside this range)
owasp: A06:2021 Vulnerable and Outdated Components
owasp_alt: A03:2021
cwe: CWE-94 Improper Control of Generation of Code
cves: CVE-2017-7494
severity: Critical
sources: SV7, CWE-94
Samba from 3.5.0 and before 4.6.4 / 4.5.10 / 4.4.14 (ports 139/445) is vulnerable to
CVE-2017-7494 (SambaCry). A client that can write to a share can upload a shared library and
make the server load it, achieving remote code execution. It does NOT apply to Samba 3.0.x;
for Samba 3.0.20 see the "username map script" entry. Remediation: patch Samba, add
"nt pipe support = no" to smb.conf as a mitigation, and restrict share write access.

## Microsoft SMBv1 (EternalBlue, MS17-010)
id: smbv1-eternalblue
status: course entry, fields added (not observed in this lab)
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-1104 Use of Unmaintained Third Party Components
cves: CVE-2017-0144
severity: Critical
sources: SV8
Windows hosts exposing SMBv1 (port 445) are vulnerable to EternalBlue, CVE-2017-0144, fixed by
bulletin MS17-010: a malformed SMBv1 packet gives remote code execution (the WannaCry and
NotPetya propagation vector). It is a Windows flaw; it does not apply to Samba. Remediation:
apply MS17-010, disable SMBv1, and block port 445 at the network perimeter.

## ProFTPD 1.3.5 mod_copy
id: proftpd-mod-copy
status: course entry, fields added (not observed: the lab runs ProFTPD 1.3.1)
owasp: A01:2021 Broken Access Control
cwe: CWE-284 Improper Access Control
cves: CVE-2015-3306
severity: High
sources: SV9, CWE-284
ProFTPD 1.3.5 with mod_copy enabled is vulnerable to CVE-2015-3306: SITE CPFR and SITE CPTO copy
files without authentication, letting an attacker plant a web shell or read sensitive files.
Remediation: upgrade ProFTPD and disable mod_copy unless required.

## OpenSSL 1.0.1 Heartbleed
id: openssl-heartbleed
status: course entry, fields added (not observed: the lab's TLS stack is OpenSSL 0.9.8)
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-125 Out-of-bounds Read
cves: CVE-2014-0160
severity: Critical
sources: SV10, CWE-125
Services using OpenSSL 1.0.1 through 1.0.1f for TLS are vulnerable to Heartbleed,
CVE-2014-0160: a malformed heartbeat request returns up to 64 KB of process memory, which can
leak private keys and session data. OpenSSL 0.9.8 has no heartbeat extension and is not
affected. Remediation: upgrade OpenSSL to 1.0.1g or later, reissue keys and certificates.

## MySQL 5.1 to 5.6 authentication bypass
id: mysql-auth-bypass
status: course entry, fields added (not observed: the lab runs MySQL 5.0.51a, outside this range)
owasp: A07:2021 Identification and Authentication Failures
cwe: CWE-287 Improper Authentication
cves: CVE-2012-2122
severity: High
sources: SV11, CWE-287
MySQL 5.1.x before 5.1.63, 5.5.x before 5.5.24 and 5.6.x before 5.6.6 (and MariaDB builds of
the same era) are affected by CVE-2012-2122: with certain memcmp implementations a repeated
login with a wrong password eventually succeeds. MySQL 5.0 is not in NVD's range. Remediation:
patch the database and never expose 3306 to untrusted networks.

## Redis 4.0 without authentication
id: redis-unauth
status: course entry, fields added (not observed in this lab)
owasp: A07:2021 Identification and Authentication Failures
cwe: CWE-306 Missing Authentication for Critical Functionality
severity: Critical
sources: SV12, CWE-306
Redis instances (port 6379) reachable without authentication can be abused for remote code
execution by writing files or loading modules through unauthenticated commands. There is no
single CVE; it is a configuration weakness. Remediation: set "requirepass", bind to localhost,
enable protected-mode, and disable MODULE and CONFIG.

## PHP-CGI query-string argument injection
id: php-cgi-arg-injection
status: course entry, fields added (not observed in this lab)
owasp: A03:2021 Injection
cwe: CWE-77 Improper Neutralization of Special Elements used in a Command
cwe_alt: CWE-88
cves: CVE-2012-1823
severity: Critical
sources: SV13, CWE-77
Web servers running php-cgi are vulnerable to CVE-2012-1823: query strings starting with "?-"
are passed to the PHP binary as command-line switches, allowing source disclosure or remote
code execution. Remediation: upgrade PHP and use PHP-FPM instead of php-cgi.

## Telnet login service (cleartext credentials)
id: telnet-cleartext
status: course entry, fields added
owasp: A02:2021 Cryptographic Failures
cwe: CWE-319 Cleartext Transmission of Sensitive Information
severity: High
sources: SV1, SV14, CWE-319
A telnet service (port 23) transmits everything, including usernames and passwords, in
cleartext. Anyone who can observe the traffic captures the credentials, and telnet is often
left enabled with default credentials. No CVE applies: CVE-1999-0619 ("the Telnet service is
running") is REJECTED on NVD as a configuration issue. Detection: the port negotiates telnet
options and shows a `login:` prompt. Remediation: disable telnet entirely and use SSH; if a
console fallback is needed, isolate it on a management network.

## ProFTPD 1.3.1 outdated FTP server
id: proftpd-131-outdated
status: NEW (observed on Metasploitable, port 2121)
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-1104 Use of Unmaintained Third Party Components
cwe_alt: CWE-352, CWE-416
cves: CVE-2008-4242, CVE-2011-4130
severity: High
sources: SV1, SV15, CWE-1104
ProFTPD 1.3.1 (2007) is far behind the maintained 1.3.x line. NVD lists CVE-2008-4242 (ProFTPD
1.3.1 splits long commands into several, so a long ftp:// URL in a browser can run FTP
commands on an existing session; CWE-352) and CVE-2011-4130 (use-after-free in the Response
API before 1.3.3g, remote code execution for authenticated users; CVSS 2.0 9.0). It is not the
mod_copy flaw of ProFTPD 1.3.5. Remediation: upgrade ProFTPD to a supported release (or remove
the second FTP daemon), and require FTPS.

## MySQL 5.0 end-of-life database server
id: mysql-50-eol
status: NEW (observed on Metasploitable, port 3306)
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-1104 Use of Unmaintained Third Party Components
cwe_alt: CWE-134
cves: CVE-2009-2446
severity: High
sources: SV1, SV16, SV11, CWE-1104
MySQL 5.0 has been out of support for over a decade (last release 5.0.96). The lab's
`5.0.51a-3ubuntu5` is inside NVD's range for CVE-2009-2446 (format strings in dispatch_command,
MySQL 4.0.0 through 5.0.83, authenticated users can crash the server; CVSS 2.0 8.5). Note that
CVE-2008-0226 (yaSSL) and CVE-2012-2122 (auth bypass) are often attached to "old MySQL" but NVD
does not list 5.0.51a for either. A reachable database port also invites password guessing.
Remediation: upgrade to a supported MySQL or MariaDB release, bind to localhost or a private
network, and require strong passwords.

## PostgreSQL 8.3 end-of-life database server
id: postgresql-83-eol
status: NEW (observed on Metasploitable, port 5432)
owasp: A06:2021 Vulnerable and Outdated Components
cwe: CWE-1104 Use of Unmaintained Third Party Components
cves: CVE-2010-1447, CVE-2009-3229
severity: High
sources: SV1, SV17, CWE-1104
PostgreSQL 8.3 reached end of life in February 2013. nmap identifies the lab server as
`PostgreSQL DB 8.3.0 - 8.3.7`, which is inside NVD's ranges for CVE-2010-1447 (PL/Perl Safe
module bypass, code execution, 8.3 before 8.3.11; CVSS 2.0 8.5) and CVE-2009-3229
(authenticated users can shut down a backend by re-LOADing libraries, 8.3 before 8.3.8).
Remediation: upgrade to a supported PostgreSQL major version, restrict pg_hba.conf to known
hosts, and do not expose 5432.

## distccd exposed without access restriction
id: distccd-exposed
status: NEW (observed on Metasploitable, port 3632)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A05:2021
cwe: CWE-306 Missing Authentication for Critical Functionality
cwe_alt: CWE-78, CWE-16
cves: CVE-2004-2687
severity: Critical
sources: SV1, SV18, SV19, CWE-306
The distcc distributed-compiler daemon runs compilation jobs for any client that connects.
NVD's CVE-2004-2687: "distcc 2.x ... when not configured to restrict access to the server
port, allows remote attackers to execute arbitrary commands via compilation jobs" (CVSS 2.0
9.3). nmap identifies `distccd v1 ((GNU) 4.2.4 ...)` on 3632. Remediation: stop distccd where it
is not needed, otherwise restrict it with `--allow` to build hosts, firewall 3632, and run it
as an unprivileged user (or over SSH with distcc's ssh mode).

## UnrealIRCd 3.2.8.1 backdoored release
id: unrealircd-backdoor
status: NEW (observed on Metasploitable, port 6667)
owasp: A06:2021 Vulnerable and Outdated Components
owasp_alt: A08:2021
cwe: CWE-506 Embedded Malicious Code
cwe_alt: CWE-20, CWE-494, CWE-1104
cves: CVE-2010-2075
severity: Critical
sources: SV1, SV20, CWE-506
UnrealIRCd 3.2.8.1 as distributed on mirror sites from November 2009 to June 2010 contained a
trojan (CVE-2010-2075, CVSS 2.0 7.5): any client could run shell commands on the server. The
IRC server reports its version in the 002 reply after a client registers ("running version
Unreal3.2.8.1"); nmap's version probe alone does not show it. Remediation: replace it with a
current, signature-verified UnrealIRCd release and check the checksum of every download.

## Unauthenticated root shell on a listening port (bindshell)
id: bindshell-root
status: NEW (observed on Metasploitable, port 1524)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A05:2021, A01:2021
cwe: CWE-306 Missing Authentication for Critical Functionality
cwe_alt: CWE-912, CWE-284
severity: Critical
sources: SV1, CWE-306, CWE-912
A shell bound to a TCP port (Metasploitable's "ingreslock" port 1524) prints a root prompt such
as `root@metasploitable:/#` to anyone who connects, with no password: full remote control of
the host. This is a backdoor or leftover from a compromise, not a product flaw, so there is no
CVE. Detection: the prompt appears on connect before any input (our scanner never sends input).
Remediation: treat the host as compromised: isolate it, find and remove the listener (inetd /
xinetd entry or process), rebuild from a clean image, and block the port.

## Default credentials printed in a login banner
id: credentials-in-banner
status: NEW (observed on Metasploitable, telnet port 23)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A01:2021
cwe: CWE-1392 Use of Default Credentials
cwe_alt: CWE-798, CWE-200, CWE-521
severity: High
sources: SV1, SV21, CWE-1392
The pre-login banner of a service tells every visitor a working username and password (the lab's
telnet banner says "Login with msfadmin/msfadmin to get started"). Combined with a cleartext,
network-reachable login, this is direct account access. Detection: a `user/password` pattern in
banner text. Remediation: remove credentials from /etc/issue and /etc/issue.net, change the
account's password, and replace default credentials on every system.

## VNC with only legacy VNC password authentication
id: vnc-weak-auth
status: NEW (observed on Metasploitable, port 5900)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A02:2021
cwe: CWE-521 Weak Password Requirements
cwe_alt: CWE-326, CWE-307
severity: Medium
sources: SV22, CWE-521, CWE-326
The server speaks RFB 3.3 and offers only security type 2, "VNC Authentication": a DES
challenge-response keyed with a password that is truncated to 8 characters, with no encryption
of the session afterwards (RFC 6143). Weak or default VNC passwords give full control of the
desktop. We did not try any password. Remediation: do not expose VNC to the network; tunnel it
over SSH or a VPN, use a server with stronger authentication, and set a strong password.

## VNC without authentication
id: vnc-no-auth
status: NEW (scanner can report it; not observed in this lab)
owasp: A07:2021 Identification and Authentication Failures
cwe: CWE-306 Missing Authentication for Critical Functionality
severity: Critical
sources: SV22, CWE-306
A VNC server that offers security type 1 ("None") hands the desktop to anyone who connects.
Remediation: require authentication, and tunnel VNC over SSH or a VPN.

## Anonymous FTP login allowed (USER anonymous accepted, no password needed)
id: ftp-anonymous-login
status: NEW (observed on Metasploitable, port 21)
owasp: A01:2021 Broken Access Control
owasp_alt: A07:2021
cwe: CWE-284 Improper Access Control
cwe_alt: CWE-287, CWE-306
cves: CVE-1999-0497
severity: Medium
sources: SV23, SV24, CWE-284
The FTP server logs in USER anonymous with any e-mail address as the password and answers
`230 Login successful` (CVE-1999-0497, "Anonymous FTP is enabled", a legacy configuration
entry). Anonymous access means no account is needed at all: anyone can read whatever the
anonymous root exposes and, if anonymous upload is enabled, store files on the server. This is
an access-control problem, separate from FTP lacking TLS. Our check stops after PWD and never
lists or transfers files. Remediation: set `anonymous_enable=NO` in vsftpd.conf unless a
public download area is intended; if it is, keep it read-only and chrooted.

## FTP without TLS (cleartext logins)
id: ftp-cleartext-auth
status: NEW (observed on Metasploitable, ports 21 and 2121)
owasp: A02:2021 Cryptographic Failures
cwe: CWE-319 Cleartext Transmission of Sensitive Information
cwe_alt: CWE-523
severity: Medium
sources: SV25, SV24, SV14, CWE-319
The server's FEAT reply lists no `AUTH TLS`, so FTP usernames, passwords and file contents
cross the network in plaintext. Remediation: require FTPS (RFC 4217; vsftpd `ssl_enable=YES`,
`force_local_logins_ssl=YES`; ProFTPD mod_tls) or replace FTP with SFTP over SSH.

## SMB null session (anonymous share listing)
id: smb-null-session
status: NEW (observed on Metasploitable, ports 139 and 445)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A01:2021
cwe: CWE-287 Improper Authentication
cwe_alt: CWE-200, CWE-284
severity: Medium
sources: SV1, SV26, CWE-287
The SMB server accepts a session with an empty user name and password and then lists its
shares (and its exact Samba version). Attackers use null sessions to map shares, users and
software before attacking. Remediation: in smb.conf set `restrict anonymous = 2`, `map to guest
= Never` and remove guest access from shares; firewall 139/445 from untrusted networks.

## SMB share readable without credentials
id: smb-anonymous-share-read
status: NEW (observed on Metasploitable, share "tmp")
owasp: A01:2021 Broken Access Control
owasp_alt: A05:2021
cwe: CWE-284 Improper Access Control
cwe_alt: CWE-732, CWE-200
severity: Medium
sources: SV1, SV26, CWE-284, CWE-732
A disk share allows an anonymous user to list its contents (the lab's `tmp` share, comment
"oh noes!"). Anonymous read exposes files; on Metasploitable the same share is also writable
(not tested by us: our scanner never writes), which is what turns SMB flaws into code
execution. Remediation: set `guest ok = no` on every share, grant access per user or group with
`valid users`, and review share permissions.

## Samba 3.0.0 to 3.0.25rc3 "username map script" command injection
id: samba-usermap-script
status: NEW (observed on Metasploitable: Samba 3.0.20-Debian)
owasp: A03:2021 Injection
owasp_alt: A06:2021
cwe: CWE-78 Improper Neutralization of Special Elements used in an OS Command
cwe_alt: CWE-1104
cves: CVE-2007-2447
severity: Critical
sources: SV27, SV28, SV1, CWE-78
Samba 3.0.0 through 3.0.25rc3 passes the user name to a shell when the "username map script"
option is set, so shell metacharacters in a login name run commands as root without valid
credentials (CVE-2007-2447; NVD CVSS 2.0 6.0, which assumes the option is off by default;
Metasploitable enables it, so in this lab it is unauthenticated root). The exact version comes
from the SMB session-setup reply ("native LAN manager: Samba 3.0.20-Debian"); nmap only says
"Samba smbd 3.X - 4.X". Not SambaCry (CVE-2017-7494 starts at 3.5.0). Remediation: upgrade
Samba (fixed in 3.0.25), and remove "username map script" from smb.conf.

## SMB message signing not required
id: smb-signing-not-required
status: NEW (observed on Metasploitable, ports 139 and 445)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A08:2021
cwe: CWE-300 Channel Accessible by Non-Endpoint
cwe_alt: CWE-294, CWE-345
severity: Medium
sources: SV26, CWE-300
The SMB server does not require message signing, so a machine in the middle can relay or alter
SMB sessions (NTLM relay). Remediation: set `server signing = mandatory` in smb.conf (and
require signing on clients through group policy on Windows).

## SMTP VRFY confirms which user accounts exist
id: smtp-user-enum
status: NEW (observed on Metasploitable, port 25)
owasp: A01:2021 Broken Access Control
owasp_alt: A07:2021
cwe: CWE-204 Observable Response Discrepancy
cwe_alt: CWE-203, CWE-200
severity: Low
sources: SV29, CWE-204
The mail server answers VRFY differently for real and non-existent users (`252 2.0.0 root`
versus `550 5.1.1 ... User unknown`), so anyone can test a list of names and learn valid
accounts for password guessing. No CVE applies: CVE-1999-0531 ("an SMTP service supports
EXPN, VRFY ...") is REJECTED on NVD. Remediation: in Postfix set `disable_vrfy_command = yes`
(and `smtpd_reject_unlisted_recipient` as appropriate).

## TLS limited to deprecated protocol versions (TLS 1.0)
id: tls-legacy-protocol
status: NEW (observed on Metasploitable, SMTP STARTTLS 25 and PostgreSQL 5432)
owasp: A02:2021 Cryptographic Failures
cwe: CWE-327 Use of a Broken or Risky Cryptographic Algorithm
cwe_alt: CWE-326, CWE-757
severity: Medium
sources: SV30, SV31, SV14, CWE-327
A handshake requiring TLS 1.2 or newer fails, and with TLS 1.0 allowed the server negotiates
TLS 1.0 (OpenSSL 0.9.8 supports nothing newer). RFC 8996 deprecates TLS 1.0 and 1.1 and NIST SP
800-52 Rev. 2 requires TLS 1.2 or later, so modern clients refuse to connect or fall back to
cleartext. Remediation: upgrade the TLS library and service, enable TLS 1.2 and 1.3 only, and
use AEAD cipher suites.

## TLS accepts Triple-DES cipher suites (Sweet32)
id: tls-3des-sweet32
status: NEW (scanner can report it; not testable from our client, see the coverage notes)
owasp: A02:2021 Cryptographic Failures
cwe: CWE-327 Use of a Broken or Risky Cryptographic Algorithm
cwe_alt: CWE-326, CWE-200
cves: CVE-2016-2183
severity: Low
sources: SV32, SV30, CWE-327
64-bit block ciphers such as 3DES let an attacker who captures enough traffic in one long session
recover plaintext through birthday collisions (CVE-2016-2183, "Sweet32"; NVD CVSS 3.1 7.5, but the
attack needs hundreds of GB of traffic, so Low here). Remediation: remove 3DES and other 64-bit
block ciphers from the server's cipher list.

## Expired TLS certificate
id: tls-cert-expired
status: NEW (observed on Metasploitable, ports 25 and 5432)
owasp: A02:2021 Cryptographic Failures
owasp_alt: A07:2021
cwe: CWE-324 Use of a Key Past its Expiration Date
cwe_alt: CWE-298, CWE-295
severity: Low
sources: SV30, SV14, CWE-324
The certificate's notAfter date has passed (the lab's snakeoil certificate expired on
2010-04-16). Clients either reject the connection or users learn to click through warnings,
which makes interception easy. Remediation: issue a current certificate and automate renewal.

## Self-signed TLS certificate
id: tls-cert-self-signed
status: NEW (observed on Metasploitable, ports 25 and 5432)
owasp: A07:2021 Identification and Authentication Failures
owasp_alt: A02:2021
cwe: CWE-295 Improper Certificate Validation
cwe_alt: CWE-296
severity: Low
sources: SV30, SV14, CWE-295
Subject and issuer are the same, so no trusted authority vouches for the server's identity;
clients can only connect by turning off validation, which also lets an interceptor's certificate
through. Remediation: use a certificate from a trusted (public or internal) CA.

## TLS certificate with a weak RSA key (under 2048 bits)
id: tls-weak-key
status: NEW (observed on Metasploitable, ports 25 and 5432)
owasp: A02:2021 Cryptographic Failures
cwe: CWE-326 Inadequate Encryption Strength
severity: Medium
sources: SV33, SV14, CWE-326
The certificate's RSA public key is 1024 bits. NIST SP 800-131A Rev. 2 disallows RSA keys below
2048 bits for digital signatures, and 1024-bit keys are within reach of well-resourced
attackers. Remediation: generate a new key of at least 2048 bits (or ECDSA P-256) and reissue
the certificate.
