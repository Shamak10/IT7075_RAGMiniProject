"""Stage 3: one agent over both partners' tools, with both brakes in the loop.

The agent (an LLM in a LangChain ReAct loop) sees the MCP tools of
recon_server.py. It chooses which tool to call and with what arguments. Every
scanning call goes through ApprovalGate first: out-of-scope targets are refused
without asking, anything else waits for a person to type APPROVE, and only then
is the call forwarded to the server together with a one-time approval token.
The `approval_token` argument is removed from the schema the model sees, so the
model cannot fill it in, and the server refuses any scan without a valid token.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

from langchain_core.tools import StructuredTool

from gate import ENV_SECRET, ApprovalGate

HERE = Path(__file__).resolve().parent

SYSTEM_PROMPT = """You are a security analyst assistant for a training lab that the user owns.
The only in-scope targets are listed in the task. Work like this:
1. Choose scanning tools that fit the task and call them on in-scope targets. Each scan is shown
   to a human who must type APPROVE. If a call is DENIED or REFUSED, do not retry the same call;
   say what was not done and continue with what you have.
2. For every distinct finding a scan reports, call the matching knowledge-base lookup
   (lookup_web_kb for web findings, lookup_service_kb for network-service findings).
3. Write the final report as a Markdown table with columns:
   target | finding | evidence (quote the tool output) | OWASP / CVE | CWE | severity | fix | KB entry
   Use ONLY identifiers that a lookup returned. If a lookup says NO CONFIDENT MATCH, write GAP in
   the OWASP / CVE and CWE columns. Then list what was refused or denied, and the remaining gaps."""


def _strip_token(schema: dict) -> dict:
    s = json.loads(json.dumps(schema))
    s.get("properties", {}).pop("approval_token", None)
    if "required" in s:
        s["required"] = [r for r in s["required"] if r != "approval_token"]
    return s


async def run_agent(task: str, llm, gate: ApprovalGate, max_steps: int = 40,
                    transcript_path: str | Path = HERE / "results" / "agent_transcript.json"):
    """Run the agent on `task`. Returns (final_report, transcript_dict)."""
    from langchain.agents import create_agent
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = {**os.environ, ENV_SECRET: gate.secret}          # the secret goes to the server only
    params = StdioServerParameters(command=sys.executable, args=[str(HERE / "recon_server.py")],
                                   env=env, cwd=str(HERE))
    calls = []
    t0 = time.perf_counter()
    errlog = open(HERE / "results" / "recon_server_stderr.log", "w")
    async with stdio_client(params, errlog=errlog) as (read, write):
        async with ClientSession(read, write) as session:
            await asyncio.wait_for(session.initialize(), timeout=60)
            listed = (await session.list_tools()).tools

            def make_tool(t):
                gated = "approval_token" in t.inputSchema.get("properties", {})

                async def call(**args):
                    args = {k: v for k, v in args.items() if v is not None}
                    rec = {"tool": t.name, "args": args, "gated": gated}
                    if gated:
                        token = gate.request(t.name, args)
                        if token is None:
                            rec["outcome"] = gate.history[-1]["decision"]
                            calls.append(rec)
                            return (f"{rec['outcome'].upper()}: the {t.name} call on {args} was not run "
                                    f"({gate.history[-1].get('detail') or 'human did not approve'}). "
                                    "Do not retry it.")
                        args = {**args, "approval_token": token}
                    res = await session.call_tool(t.name, args)
                    text = "\n".join(c.text for c in res.content if getattr(c, "type", "") == "text")
                    rec["outcome"] = "ran" if not text.startswith("Refused") else "refused_by_server"
                    rec["result_head"] = text[:300]
                    calls.append(rec)
                    if gated:
                        print(f"RESULT           {text.splitlines()[0][:100]} ... ({len(text)} chars)")
                    return text

                return StructuredTool.from_function(
                    coroutine=call, name=t.name, description=t.description or "",
                    args_schema=_strip_token(t.inputSchema))

            tools = [make_tool(t) for t in listed]
            agent = create_agent(llm, tools, system_prompt=SYSTEM_PROMPT)
            result = await agent.ainvoke({"messages": [("user", task)]},
                                         config={"recursion_limit": max_steps * 2})
    msgs = result["messages"]
    usage = [getattr(m, "usage_metadata", None) or {} for m in msgs]
    transcript = {
        "task": task,
        "tools_offered": [t.name for t in listed],
        "calls": calls,
        "approvals": gate.history,
        "seconds": round(time.perf_counter() - t0, 1),
        "llm_turns": sum(1 for m in msgs if m.type == "ai"),
        "input_tokens": sum(u.get("input_tokens", 0) for u in usage),
        "output_tokens": sum(u.get("output_tokens", 0) for u in usage),
        "final_report": msgs[-1].content if isinstance(msgs[-1].content, str) else str(msgs[-1].content),
    }
    Path(transcript_path).write_text(json.dumps(transcript, indent=1))
    return transcript["final_report"], transcript
