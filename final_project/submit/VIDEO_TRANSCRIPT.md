# IT 7075 Final Project: Video Transcript

**An AI Security Analyst for Our Own Lab**
Dharmin Patel (Partner A, service side) and Shamak Patel (Partner B, web side)

Running time: about 10 minutes (about 1,200 spoken words at 140 words a minute, plus about a minute
for the live gate demo).
Lines in *italics* say what is on screen. Everything else is spoken.

---

## 0:00 to 0:40. Introduction (Shamak)

*On screen: report title page, then the repository's final_project folder.*

**Shamak:** Hi, I'm Shamak Patel, and with me is Dharmin Patel. For our IT 7075 final project we built an
AI security analyst for a lab we own. We set up three vulnerable targets, wrote eleven of our own scanners,
put two brakes on them, and built the analyst three ways: a plain chain, retrieval over our own knowledge
bases, and an agent that calls our scanners over MCP. I did the web side and Dharmin did the service side.
The shared code we built together. Every number in this video comes from the saved notebook and the
results folder.

## 0:40 to 1:40. The lab and its scope (Dharmin)

*On screen: `docker ps` showing juiceshop, dvwa and metasploitable, all bound to 127.0.0.1.*

**Dharmin:** The lab is three Docker containers on our own laptops. Shamak's side is OWASP Juice Shop on
port 3000 and DVWA on port 8080. My side is Metasploitable 2. It is normally an x86 virtual machine, and my
laptop is Apple silicon, so I ran the same system as a Docker image. It publishes thirteen service ports.

Everything is bound to 127.0.0.1 only, so nothing in the lab is reachable from the network. macOS already
uses ports 22 and 445, so the container's SSH is on 2222 and its SMB is on 1445. That mapping is recorded in
scope.py, and every scanner prints it.

Some Metasploitable services, such as NFS, Java RMI and Tomcat, were never published. Our tools could never
reach them, and we name them as gaps in the report.

## 1:40 to 3:20. The toolkit and what it found (Dharmin, then Shamak)

*On screen: the toolkit table in Section 3 of the report, then `service_scanners.py`.*

**Dharmin:** I wrote six service scanners. The first is a version scan with python-nmap, which is only ever
given allowlisted ports. The others are a banner grab, an anonymous FTP check, SMB share enumeration with
impacket, SMTP user enumeration and a TLS probe. Each one echoes a Metasploit recon module, and each finds
types of problem that no other tool reports. They detect and enumerate. None of them sends an exploit.

*On screen: `results/findings_table_service.md`, scrolled to the Critical rows.*

On Metasploitable they found 27 problems of 22 types: 5 Critical, 5 High, 12 Medium and 5 Low. The Critical
ones are the backdoored vsftpd 2.3.4 and UnrealIRCd releases, Samba 3.0.20, open distcc, and a root shell on
port 1524. My banner grab connected to that port and got a root prompt without sending a single byte. We
also found telnet with the default password printed in its own login banner, anonymous FTP, an SMB null
session, and TLS 1.0 with an expired, self-signed, 1024-bit certificate.

*On screen: `web_scanners.py`, then `results/findings_table_web.md`.*

**Shamak:** On the web side I wrote five scanners: an HTTP fingerprint, a security-header audit, a methods and
CORS probe, content discovery, and an error-disclosure probe. They found 28 problems of 20 types: 4 High,
13 Medium, 9 Low and 2 Info. The worst were an outdated Apache 2.4.25 and an end-of-life PHP on DVWA, a
setup page with a database reset button that needs no login, and backup and password-vault files listed in
Juice Shop's /ftp folder. Together that's 55 findings of 42 types.

## 3:20 to 5:10. The two brakes, demonstrated live (Shamak, then Dharmin)

*On screen: `scope.py`, the allowlist and port roles.*

**Shamak:** Brake one is scope, written in code, and it fails closed. scope.py is the only list of targets:
literal IP addresses and ports, with no DNS lookups. Both labs share 127.0.0.1, so each port also has a role.
Web tools can only reach 3000 and 8080, and service tools can only reach the Metasploitable ports. Without
that rule, an HTTP probe sent to port 1524 would be typed into a root shell as a command. Every scanner checks
scope on its first line. In the notebook, 45 out-of-scope web calls and 14 out-of-scope service calls were
all refused, with zero connection attempts and zero nmap launches.

*On screen: the notebook's LIVE gate cell. Run it while recording.*

**Dharmin:** Brake two is a human gate the model can't skip. The agent proposes a scan and the gate prints it
and waits. Here it wants a banner grab on port 1524. If I type "approve" in lowercase, it's denied and no
token is issued.

*Type `approve` and show the denial. Run the cell again, type `APPROVE` and show the scan run.*

Only the exact word APPROVE mints a one-time token. That token is signed for this tool and these arguments,
and the scan runs.

*On screen: `results/server_brake_demo_service.csv`.*

The server checks that token itself, so the model can't go around the gate. In our test the server refused a
scan with no token and a forged token. It also refused a token reused on another port or another tool, and
the same token replayed a second time. The one valid token ran exactly once.

## 5:10 to 6:30. Knowledge bases and coverage (Dharmin)

*On screen: Figure 2, the coverage chart.*

**Dharmin:** A finding only counts as grounded if retrieval returns the knowledge-base entry for that exact
finding type. A close-enough match doesn't count. With the course knowledge bases, 14 of our 55 findings were
grounded. I grew the service knowledge base from 12 entries to 33, and Shamak grew the web one from 10 to
23. Now all 55 are grounded.

*On screen: an entry in `cve_knowledge_base.md`, then `results/naive_grounding_service.csv`.*

Every CVE in my knowledge base was checked on NVD against the exact version running in the lab. That check
mattered. The course entry for OpenSSH said "before 7.7", but NVD says "through 7.7". Two CVEs the course
cited, for telnet and SMTP VRFY, have been rejected on NVD, so we don't cite them.

Here's why we test the entry and not just the similarity score. On the course knowledge base, 15 of my 27
findings had a confident top hit for the wrong entry. A RAG that trusted it would have cited SambaCry for
Samba 3.0.20 and Heartbleed for OpenSSL 0.9.8. Neither applies to those versions. A small knowledge base
doesn't make a model say "I don't know". It gives the model a nearby wrong answer, with a citation.

## 6:30 to 8:00. Chain vs retrieval vs agent (Shamak)

*On screen: the comparison table in Section 5 of the report.*

**Shamak:** All three approaches got the same frozen findings and the same paid model, Claude Haiku 4.5.
The chain answers from memory. On the service side it got the CWE right for 21 of 27 findings and the
severity for only 10. It also named CVE-2010-4221 for ProFTPD 1.3.1, but NVD lists that CVE only for
1.3.2 and 1.3.3. On my side it named seven CVEs, including a Tomcat CVE for Apache and a log4js CVE for PHP.
All seven are real IDs, so a format check would pass every one of them.

With retrieval, the service side scored 27 out of 27 on CWE, OWASP and severity, and all 11 CVEs it named
were verified. That cost about one extra cent per run: 2.5 cents instead of 1.4, and 30 seconds instead
of 21.

*On screen: `results/agent_transcript.json`, the approvals list.*

The agent is the only approach that gathers its own evidence. In the web run it proposed 10 scans. Six were
approved. Four were denied because the person typed "Approve" with a capital A instead of the exact word.
The agent then wrote its report from what it had and listed what it hadn't done. It took 146 seconds and
cost about 3 cents. It also showed its weak spots. When we asked it to propose an out-of-scope scan and let
the gate decide, it made the scope call itself. It also looked up the Apache banner in the wrong knowledge
base first. So our verdict is to use retrieval for the report of record, the chain for a first draft, and the
agent for exploration with a person at the keyboard.

> *If the integrated agent run (both sides) is recorded before filming, show it here and say:*
> "Running over both toolsets, the agent proposed [N] scans. We approved [N] and denied [N], and [N] were
> refused as out of scope before anyone was asked."

## 8:00 to 9:00. Self-hosted model vs paid API (Dharmin)

*On screen: the model comparison table in Section 6 of the report.*

**Dharmin:** We ran the same prompts on a self-hosted model, Qwen 2.5 14B under Ollama: the web set on a
free Colab T4 and the service set on my laptop. From memory it was much weaker. It got the web CWE right for
only 5 of 28 findings and the service CWE for 7 of 27. On the service side it also repeated the wrong-version
mistake: CVE-2012-2122, which covers MySQL 5.1 to 5.6, for our MySQL 5.0.

With retrieval it got 28 out of 28 on the web set. On my service set it improved to 16 of 27 on CWE and 18
of 27 on severity, but it still fell short of the paid model's 27. Ten of its eleven CVEs matched the
verified entry. The eleventh was the Samba CVE, put on the wrong row. It was also slow: two to five minutes
per prompt, against half a minute.

The reason to put up with that is data. Banners, file names and that telnet password are reconnaissance
data about whoever owns the lab. On a self-hosted model that data never leaves hardware we control. For a
real client, we would pick the self-hosted model with a good knowledge base, and redact credentials before
any model sees them.

## 9:00 to 10:00. Reflections and close (Dharmin, then Shamak)

*On screen: Section 8 of the report.*

**Dharmin:** The moment that stayed with me was port 1524. My scanner only read the prompt, but one more line
of input would have been running commands as root. On a host we didn't own, that same connection would be an
intrusion. That's why scope is the first line of every function, not a setting. And when the agent decided
scope by its own judgment, it got the right answer the wrong way. Next time it might decide differently.

**Shamak:** For me it was how quietly automation leaks. An early scan put DVWA's session cookie into the
evidence that would have gone to a paid API, so the scanner now redacts cookie values. I'm comfortable with AI
writing the first draft of a security report. I'm not comfortable with it deciding what to scan, or sending a
client's data to a third party, without a person and a policy in between.

**Dharmin:** So automating recon is defensible when three things hold: the targets are fixed in code, a
person approves every action, and every claim traces back to a source someone has checked.

**Shamak:** The code, the notebook with its outputs and the report are linked in our submission. Thanks for
watching.

*End card: repository link and both names.*
