# Final project: an AI security analyst for our own lab

IT 7075 capstone. We built a lab, wrote our own scanners, put brakes on them, and built the
assistant three ways (chain, retrieval, agent over MCP).

* **Partner A (service side):** Metasploitable 2 or a vulnerable service image, `cve_knowledge_base.md`,
  `service_scanners.py`. *Not started yet; the hooks are in place (see below).*
* **Partner B (web side):** OWASP Juice Shop and DVWA, `web_security_kb.md`, `web_scanners.py`.
* **Together:** `scope.py`, `gate.py`, `recon_server.py`, `agent.py`, the model comparison.

## Files

| File | What it is |
|---|---|
| `final_project.ipynb` | The run notebook, outputs saved: scans, guardrails, Stages 1-3, coverage, model comparison |
| `hosted_model_colab.ipynb` | Runs the same Stage 1/2 prompts on the self-hosted model (Ollama `qwen2.5:14b` on a Colab T4) |
| `recon_server.py` | MCP server: every scanner from both sides plus both KB lookups, behind the two brakes |
| `web_scanners.py` | Partner B's five scanners (plain functions; the server wraps them) |
| `scope.py` | The one allowlist. Every tool checks it on its first line |
| `gate.py` | The human gate (typed `APPROVE`) and the one-time approval tokens the server checks |
| `agent.py` | Stage 3: LangChain ReAct agent over the MCP tools, every scan routed through the gate |
| `kb.py` | KB parsing, retrieval (all-MiniLM-L6-v2) and the grounded/gap coverage check |
| `stages.py` | Stage 1 and 2 prompts (shared by both models) and the scorer |
| `llm.py` | Paid API (OpenAI or Anthropic) and self-hosted model behind one interface |
| `web_security_kb.md` | Web KB, grown from the course file: 23 entries, each with id, OWASP, CWE, severity, fix, sources |
| `kb_baseline/` | The course web KB (before) and our v1 (kept for the before/after measurement) |
| `cve_knowledge_base.md` | Service KB. Still the unchanged course file, for Partner A to grow |
| `SOURCES.md` | Every cited advisory, CWE, OWASP page and NVD entry, all checked to load |
| `results/` | Everything the notebook writes (raw scans, coverage, demos, audit logs, model runs) |
| `CONTRIBUTIONS.md` | Who did what, signed by both partners |

## Run it

```bash
docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run -d --name dvwa --platform linux/amd64 -p 127.0.0.1:8080:80 vulnerables/web-dvwa
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env        # add your API key; .env is git-ignored
```

Open `final_project.ipynb` with the "Python 3.12 (Final Project)" kernel and run it top to
bottom. Cells marked LIVE stop and wait for you to type `APPROVE`.

## The two brakes

1. **Scope, in code, fail closed.** `scope.py` lists literal IPs and ports (no DNS). Every scanner
   calls `require_url` on its first line; every individual request is re-checked; redirects are
   followed by hand and re-checked; proxies are disabled. The notebook wraps
   `socket.create_connection` and shows 45 out-of-scope calls making 0 connection attempts.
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

## For Partner A

1. Add your lab to `ALLOWED_TARGETS` in `scope.py` (literal IP and the ports only).
2. Write `service_scanners.py` with a `SCANNERS = {name: function}` dict. Each function takes
   `host` (and `port` if needed), calls `scope.require_host_port` on its first line, and returns
   `{"tool", "target", "metasploit_echo", "raw", "findings": [{"type", "title", "evidence",
   "target", "tool"}]}`. `recon_server.py` registers them automatically behind both brakes.
3. Grow `cve_knowledge_base.md` with `## ` entries that carry an `id:` line matching your
   finding types (same format as `web_security_kb.md`), and add your sources to `SOURCES.md`.
4. Add your target to `TASK` in section 5 of the notebook, and your scans to section 1.
