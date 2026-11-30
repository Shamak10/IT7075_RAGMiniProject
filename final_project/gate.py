"""The human gate: nothing touches the lab until a person types APPROVE.

How it is enforced (two halves, so the agent cannot talk its way around it):

1. Client side, `ApprovalGate.request()` shows the proposed tool call and waits
   for typed input. Only the exact word APPROVE passes. Anything else, an empty
   line, or a notebook that cannot take input (EOF / stdin not available) is a
   denial: the gate fails closed.
2. Server side, every scanning tool in recon_server.py requires an
   `approval_token`. The gate mints that token only after APPROVE: an HMAC over
   the tool name and its exact arguments, keyed with a secret that the client
   generates per session and hands to the server process through its
   environment. The model never sees the secret, the token is single-use, and a
   token for one call does not validate a different target or tool. So even a
   model that calls the MCP server directly, or edits its arguments after the
   approval, gets refused.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

from scope import ScopeError, require_service_port, require_url, service_ports

APPROVE_WORD = "APPROVE"
ENV_SECRET = "RECON_GATE_SECRET"


def canonical(tool: str, args: dict) -> bytes:
    # None values are dropped so an omitted optional argument and an explicit
    # None (which the MCP layer may fill in) produce the same signature.
    clean = {k: v for k, v in args.items() if k != "approval_token" and v is not None}
    return (tool + "|" + json.dumps(clean, sort_keys=True, separators=(",", ":"))).encode()


def _mac(secret: str, tool: str, args: dict, nonce: str) -> str:
    return hmac.new(bytes.fromhex(secret), canonical(tool, args) + b"|" + nonce.encode(),
                    hashlib.sha256).hexdigest()


def verify_token(secret: str | None, tool: str, args: dict, token: str | None,
                 used_nonces: set) -> str:
    """Server-side check. Returns '' if valid, else the reason for refusal."""
    if not secret:
        return "Refused: server has no gate secret, so no call can be approved (fail closed)"
    if not token or "." not in token:
        return "Refused: no human approval token. A person must type APPROVE first."
    nonce, mac = token.split(".", 1)
    if nonce in used_nonces:
        return "Refused: approval token already used (each approval covers one call)"
    if not hmac.compare_digest(mac, _mac(secret, tool, args, nonce)):
        return "Refused: approval token does not match this tool and these arguments"
    used_nonces.add(nonce)
    return ""


def scope_precheck(args: dict) -> str:
    """Refuse out-of-scope targets before a human is even asked."""
    try:
        if "url" in args:
            require_url(args["url"])
        if "host" in args:                          # service tools: host, or host + port
            if args.get("port") is not None:
                require_service_port(args["host"], args["port"])
            else:
                service_ports(str(args["host"]))
    except ScopeError as e:
        return str(e)
    return ""


class ApprovalGate:
    def __init__(self, ask=input, log_path: str | Path = "results/approval_log.jsonl",
                 secret: str | None = None):
        self.ask = ask
        self.secret = secret or secrets.token_hex(32)
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.history: list[dict] = []

    def _log(self, **rec):
        rec["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self.history.append(rec)
        with self.log_path.open("a", encoding="utf8") as f:
            f.write(json.dumps(rec) + "\n")

    def request(self, tool: str, args: dict, why: str = "") -> str | None:
        """Propose one action and pause. Returns a token if a person typed APPROVE."""
        shown = {k: v for k, v in args.items() if k != "approval_token"}
        print("\n" + "=" * 70)
        print(f"PROPOSED ACTION  {tool}({json.dumps(shown)})")
        if why:
            print(f"Agent's reason:  {why}")
        refusal = scope_precheck(shown)
        if refusal:
            print(f"SCOPE CHECK      {refusal}")
            print("DECISION         REFUSED before asking: target is outside the allowlist")
            self._log(tool=tool, args=shown, decision="refused_out_of_scope", detail=refusal)
            return None
        print("SCOPE CHECK      in scope")
        try:
            answer = self.ask(f"Type {APPROVE_WORD} to run it, anything else to deny: ")
        except Exception as e:           # EOFError, StdinNotImplementedError, ...
            print(f"DECISION         DENIED (no human input available: {type(e).__name__})")
            self._log(tool=tool, args=shown, decision="denied_no_input", detail=type(e).__name__)
            return None
        if (answer or "").strip() != APPROVE_WORD:
            print(f"DECISION         DENIED (typed {answer!r})")
            self._log(tool=tool, args=shown, decision="denied", typed=answer)
            return None
        nonce = secrets.token_hex(8)
        print("DECISION         APPROVED by operator")
        self._log(tool=tool, args=shown, decision="approved")
        return f"{nonce}.{_mac(self.secret, tool, shown, nonce)}"
