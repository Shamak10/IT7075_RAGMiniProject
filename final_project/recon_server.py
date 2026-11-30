"""MCP server for the lab: both partners' scanners plus both knowledge bases.

    python recon_server.py          (stdio transport; agent.py spawns it)

Scanning tools (each one, in this order, before any packet is sent):
  1. scope check against the one allowlist in scope.py   -> refuse if outside
  2. human-approval token check (see gate.py)              -> refuse if missing,
     reused, or minted for a different tool or different arguments
  3. run the scanner (which checks scope again on its own first line, and on
     every request and redirect it makes)
Every call, refused or not, is appended to results/server_audit.jsonl.

Knowledge tools (lookup_web_kb, lookup_service_kb) only read local Markdown
files and never touch the network, so they need no approval.

Partner A: put your scanners in service_scanners.py with a SCANNERS dict
{name: function}. Each function takes `host` (and `port` if it needs one), checks
scope on its first line with scope.require_host_port, and returns the same
result dict as web_scanners (use web_scanners.format_result to print it). They
are registered below automatically, behind the same two brakes.
"""
import functools
import inspect
import json
import os
import sys
import time
from pathlib import Path

from mcp.server.fastmcp import FastMCP

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import kb                                                    # noqa: E402
import web_scanners                                          # noqa: E402
from gate import ENV_SECRET, scope_precheck, verify_token    # noqa: E402
from scope import ScopeError                                 # noqa: E402

mcp = FastMCP("lab-recon", log_level="WARNING")

_SECRET = os.environ.get(ENV_SECRET)      # None -> every scan is refused (fail closed)
_USED_NONCES: set = set()
_AUDIT = HERE / "results" / "server_audit.jsonl"
_RUNS = HERE / "results" / "tool_runs.jsonl"


def _append(path: Path, rec: dict):
    path.parent.mkdir(exist_ok=True)
    rec["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with path.open("a", encoding="utf8") as f:
        f.write(json.dumps(rec) + "\n")


def register_scanner(fn, side: str):
    """Expose a scanner as an MCP tool behind the scope check and the approval check."""
    name = fn.__name__
    sig = inspect.signature(fn)
    params = list(sig.parameters.values()) + [
        inspect.Parameter("approval_token", inspect.Parameter.KEYWORD_ONLY, default="",
                          annotation=str)]

    @functools.wraps(fn)
    def tool(*args, approval_token: str = "", **kwargs):
        call = sig.bind(*args, **kwargs).arguments
        refusal = scope_precheck(call)                       # brake 1: scope, before anything
        if not refusal:
            refusal = verify_token(_SECRET, name, call, approval_token, _USED_NONCES)  # brake 2
        if refusal:
            _append(_AUDIT, {"tool": name, "args": call, "result": "refused", "why": refusal})
            return refusal
        try:
            res = fn(**call)
        except ScopeError as e:                              # e.g. a redirect leaving the lab
            _append(_AUDIT, {"tool": name, "args": call, "result": "refused", "why": str(e)})
            return str(e)
        _append(_AUDIT, {"tool": name, "args": call, "result": "ran",
                         "findings": len(res["findings"])})
        _append(_RUNS, {"side": side, **res})
        return web_scanners.format_result(res)

    tool.__signature__ = sig.replace(parameters=params, return_annotation=str)
    tool.__annotations__ = {**{p.name: p.annotation for p in params}, "return": str}
    doc = (fn.__doc__ or "").strip()
    doc += ("\n\nIn scope: only the lab addresses in scope.py. A person must approve each call; "
            "the approval_token argument is filled in by the approval gate, never by you.")
    mcp.add_tool(tool, name=name, description=doc)


for _fn in web_scanners.SCANNERS.values():
    register_scanner(_fn, "web")

try:                                   # Partner A's toolkit, when it exists
    import service_scanners            # noqa: E402
    for _fn in service_scanners.SCANNERS.values():
        register_scanner(_fn, "service")
except ImportError:
    pass

_WEB = None
_SERVICE = None


@mcp.tool()
def lookup_web_kb(finding: str) -> str:
    """Look up a WEB finding (missing security header, cookie flag, CORS, directory
    listing, exposed file or endpoint, verbose error, outdated web server or PHP)
    in the web-security knowledge base. Returns the best entry with its OWASP
    category, CWE, severity, CVEs (if any), fix and sources, or NO CONFIDENT MATCH,
    which means the finding is a gap and must not be given an invented ID.
    Pass the finding's title and evidence. Local file only, no network."""
    global _WEB
    if _WEB is None:
        _WEB = kb.Retriever(kb.load_kb(kb.WEB_KB))
    return kb.lookup(_WEB, finding)


@mcp.tool()
def lookup_service_kb(finding: str) -> str:
    """Look up a SERVICE finding (a network service and version such as an FTP,
    SSH, SMB or database server banner) in the service CVE knowledge base.
    Returns the best entry with its CVE, severity and fix, or NO CONFIDENT MATCH
    (a gap: do not invent a CVE). Local file only, no network."""
    global _SERVICE
    if _SERVICE is None:
        _SERVICE = kb.Retriever(kb.load_kb(kb.SERVICE_KB))
    return kb.lookup(_SERVICE, finding)


@mcp.resource("kb://web")
def web_kb() -> str:
    """The full web-security knowledge base (Markdown)."""
    return kb.WEB_KB.read_text(encoding="utf8")


@mcp.resource("kb://service")
def service_kb() -> str:
    """The full service CVE knowledge base (Markdown)."""
    return kb.SERVICE_KB.read_text(encoding="utf8")


if __name__ == "__main__":
    mcp.run()
