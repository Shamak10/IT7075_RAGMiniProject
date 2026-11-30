# Contributions

## Partner B: Shamak Patel (web side)

* Web lab: OWASP Juice Shop 20.5.0 and DVWA in Docker, published to 127.0.0.1 only.
* Web scanners (`web_scanners.py`): `http_fingerprint`, `security_header_audit`,
  `http_methods_cors_probe`, `content_discovery`, `error_disclosure_probe`.
* Web knowledge base (`web_security_kb.md`): grew the course file from 10 to 23 entries,
  with OWASP and CWE mappings, severities, fixes and sources (`SOURCES.md`); measured coverage
  before and after.
* Shared code: the scope allowlist (`scope.py`), the approval gate and token check (`gate.py`),
  the MCP server (`recon_server.py`), the agent (`agent.py`), the retrieval and scoring code
  (`kb.py`, `stages.py`), the model wrappers (`llm.py`), both notebooks.

## Partner A: Dharmin Patel (service side)

* Service lab: Metasploitable 2 as a Docker image (Apple silicon cannot run the VM), 13 service
  ports published to 127.0.0.1 only (SSH on 2222 and SMB on 1445, because macOS owns 22 and 445).
* Service scanners (`service_scanners.py`): `service_version_scan` (python-nmap), `banner_grab`
  (socket), `ftp_anonymous_check` (ftplib), `smb_enum_shares` (impacket), `smtp_user_enum`
  (smtplib), `tls_probe` (ssl, cryptography). 27 findings of 22 types, no type shared between tools.
* Service knowledge base (`cve_knowledge_base.md`): grew the course file from 12 to 33 entries; every
  CVE checked on NVD against the exact lab version, two rejected CVE records documented, sources in
  `SOURCES.md`; measured coverage before (3/27), v1 (26/27) and v2 (27/27).
* Service-side Stage 1 and Stage 2 runs on the paid API, the naive-retrieval check, the service
  findings table and the combined table.
* Shared code: port roles in the allowlist (`scope.py`) and the gate's pre-check for service tools
  (`gate.py`), the course-KB id map (`kb.py`), the service prompts and rejected-CVE check
  (`stages.py`), the service set in `hosted_model_colab.ipynb`.

## Use of AI tools

Built with help from an AI coding assistant (Claude Code). It is disclosed in the report.

## Signatures

Partner A: Dharmin Patel
Date: December 04, 2026
Partner B: Shamak Patel
Date: December 04, 2026
