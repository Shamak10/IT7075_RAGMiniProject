# Final project: an AI security analyst for our own lab

IT 7075 capstone. We built a lab, wrote our own scanners, put brakes on them, and built the
assistant three ways (chain, retrieval, agent over MCP).

* **Partner A (service side):** Metasploitable 2 (in Docker), `cve_knowledge_base.md`,
  `service_scanners.py`.
* **Partner B (web side):** OWASP Juice Shop and DVWA, `web_security_kb.md`, `web_scanners.py`.
* **Together:** `scope.py`, `gate.py`, `recon_server.py`, `agent.py`, the model comparison.

## Files

| File | What it is |
|---|---|
| `final_project.ipynb` | The run notebook, outputs saved: scans, guardrails, Stages 1-3, coverage, model comparison |
| `hosted_model_colab.ipynb` | Runs the same Stage 1/2 prompts (web set, then service set) on the self-hosted model (Ollama `qwen2.5:14b` on a Colab T4) |
| `recon_server.py` | MCP server: every scanner from both sides plus both KB lookups, behind the two brakes |
| `web_scanners.py` | Partner B's five scanners (plain functions; the server wraps them) |
| `service_scanners.py` | Partner A's six scanners: nmap -sV, banner grab, anonymous FTP, SMB shares, SMTP VRFY, TLS |
| `scope.py` | The one allowlist. Every tool checks it on its first line |
| `gate.py` | The human gate (typed `APPROVE`) and the one-time approval tokens the server checks |
| `agent.py` | Stage 3: LangChain ReAct agent over the MCP tools, every scan routed through the gate |
| `kb.py` | KB parsing, retrieval (all-MiniLM-L6-v2) and the grounded/gap coverage check |
| `stages.py` | Stage 1 and 2 prompts (shared by both models) and the scorer |
| `llm.py` | Paid API (OpenAI or Anthropic) and self-hosted model behind one interface |
| `web_security_kb.md` | Web KB, grown from the course file: 23 entries, each with id, OWASP, CWE, severity, fix, sources |
| `kb_baseline/` | The course KBs (before) and our v1s, kept for the before/after measurements |
| `cve_knowledge_base.md` | Service KB, grown from the course file: 33 entries, each with id, CVEs checked against NVD for the exact lab version, CWE, OWASP, severity, fix, sources |
| `SOURCES.md` | Every cited advisory, CWE, OWASP page and NVD entry, all checked to load |
| `results/` | Everything the notebook writes (raw scans, coverage, demos, audit logs, model runs) |
| `CONTRIBUTIONS.md` | Who did what, signed by both partners |

## Run it

```bash
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run -d --name dvwa --platform linux/amd64 -p 127.0.0.1:8080:80 vulnerables/web-dvwa
# Metasploitable 2 (macOS owns 22 and 445, so SSH -> 2222 and SMB -> 1445; the rest keep their ports)
docker run -d --name metasploitable --platform linux/amd64 --hostname metasploitable \
  -p 127.0.0.1:21:21 -p 127.0.0.1:2222:22 -p 127.0.0.1:23:23 -p 127.0.0.1:25:25 \
  -p 127.0.0.1:139:139 -p 127.0.0.1:1445:445 -p 127.0.0.1:1524:1524 -p 127.0.0.1:2121:2121 \
  -p 127.0.0.1:3306:3306 -p 127.0.0.1:3632:3632 -p 127.0.0.1:5432:5432 \
  -p 127.0.0.1:5900:5900 -p 127.0.0.1:6667:6667 \
  tleemcjr/metasploitable2 sh -c "/bin/services.sh && tail -f /dev/null"
brew install nmap                                   # python-nmap drives the nmap binary
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env        # add your API key; .env is git-ignored
```

Open `final_project.ipynb` with the "Python 3.12 (Final Project)" kernel and run it top to
bottom. Cells marked LIVE stop and wait for you to type `APPROVE`.

## The two brakes

1. **Scope, in code, fail closed.** `scope.py` lists literal IPs and ports (no DNS), and gives each
   allowed port a role: the web scanners may reach only 3000 and 8080, the service scanners only the
   Metasploitable ports (so an HTTP probe can never be typed into the root shell on 1524). Every
   scanner checks scope on its first line (`require_url` / `require_service_port`); every request,
   redirect and socket is re-checked; nmap is only ever given the allowlisted ports. The notebook
   shows 45 web and 14 service out-of-scope calls making 0 connection attempts and 0 nmap launches.
2. **A human gate.** The agent proposes a call and the gate prints it and waits. Only the exact
   word `APPROVE` mints a one-time HMAC token bound to that tool and those arguments. The server
   refuses any scan without a valid token, so the model cannot skip the gate by calling the
   server directly, change the target after approval, or reuse an approval. With no keyboard
   (a scripted run) the gate denies. KB lookups read local files only and are not gated.

## Web-side results so far (from the saved notebook)

* 28 findings of 20 types across the two targets. Severities: 4 High, 13 Medium, 9 Low, 2 Info.
* Coverage on the same 28 findings: course KB **11/28**, our v1 **27/28** (one retrieval miss),
  v2 **28/28**. SQL injection and XSS are named gaps: they would need attack payloads, which a
  recon-only toolkit does not send.
* Self-hosted model (`qwen2.5:14b`, Ollama, Colab T4) on the frozen evaluation set: from memory
  (Stage 1) OWASP 10/28, CWE 5/28, no CVE for Apache 2.4.25; with retrieval (Stage 2) 28/28 on
  OWASP, CWE and severity with the 5 NVD-verified CVEs, but its JSON was invalid (an unescaped
  quote copied from a KB title), which the scorer recovers and reports. 103 s and 215 s on the T4.
* Paid-API rows and the live agent run need an API key (see `.env.example`).

## Service-side results (from the saved notebook)

* Lab: Metasploitable 2 in Docker, 13 service ports on 127.0.0.1. Six scanners over MCP, each with its
  own finding types: 27 findings of 22 types (5 Critical, 5 High, 12 Medium, 5 Low): the vsftpd 2.3.4
  and UnrealIRCd 3.2.8.1 backdoored releases, a root shell on 1524, distcc, Samba 3.0.20 "username map
  script", telnet with the default credentials in its banner, anonymous FTP, SMB null session and
  readable share, VRFY, VNC, TLS 1.0 only with an expired self-signed 1024-bit certificate, and
  end-of-life ProFTPD, MySQL, PostgreSQL and OpenSSH.
* Coverage on the same 27 findings: course KB **3/27**, our v1 **26/27** (one retrieval miss),
  v2 **27/27**. A top-hit retriever on the course KB would have attached a wrong CVE to 15 of them
  (SambaCry to Samba 3.0.20, Heartbleed to OpenSSL 0.9.8, EternalBlue to Samba).
* Paid API (`claude-haiku-4-5`) on the frozen service set: from memory CWE 21/27, severity 10/27, all
  verified CVEs named on 4 of 9 findings, and one real CVE for the wrong version (CVE-2010-4221 for
  ProFTPD 1.3.1); with retrieval 27/27 on CWE, OWASP and severity and 9/9, 11 CVEs all verified.
  $0.014 and $0.025.
* Named gaps: 3DES not testable from our client, weak Debian keys not visible in a banner, no password
  guessing, backdoors reported by version only, Metasploitable services we did not publish.

## Still to run by hand

* **Integrated agent (LIVE):** section 5, "Integrated run". It needs a person typing `APPROVE`, so it
  was not run unattended. Also re-run the service-side LIVE cell in section 2 and type `APPROVE` (its
  saved output is the unattended denial).
* **Self-hosted model on the service set:** run `hosted_model_colab.ipynb` on a Colab T4 and save
  `hosted_outputs_service.json` in `results/`, then re-run the service model-comparison cell.
