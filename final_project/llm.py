"""The two models: a paid API and a self-hosted open model, behind one interface.

Keys live in final_project/.env (git-ignored), never in code:
    OPENAI_API_KEY=...         -> gpt-4o-mini           (or set API_MODEL)
    ANTHROPIC_API_KEY=...      -> claude-haiku-4-5      (used if no OpenAI key)
    HOSTED_LLM_BASE_URL=http://<host>:11434/v1   (Ollama's OpenAI-compatible API)
    HOSTED_LLM_MODEL=qwen2.5:14b

The hosted model runs on Jetstream2 or, as the assignment allows, on a free
Colab GPU (hosted_model_colab.ipynb runs the identical prompts there).
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
load_dotenv(HERE / ".env")
load_dotenv(HERE.parent / ".env")

# USD per 1M tokens (input, output). List prices checked 2026-11; re-check before quoting.
PRICES = {
    "gpt-4o-mini": (0.15, 0.60),
    "claude-haiku-4-5": (1.00, 5.00),
}


def api_available() -> bool:
    return bool(os.getenv("OPENAI_API_KEY") or os.getenv("ANTHROPIC_API_KEY"))


def api_llm(temperature: float = 0.0):
    """Return (chat_model, label). Raises RuntimeError if no key is configured."""
    if os.getenv("OPENAI_API_KEY"):
        from langchain_openai import ChatOpenAI
        name = os.getenv("API_MODEL", "gpt-4o-mini")
        return ChatOpenAI(model=name, temperature=temperature, timeout=120), name
    if os.getenv("ANTHROPIC_API_KEY"):
        from langchain_anthropic import ChatAnthropic
        name = os.getenv("API_MODEL", "claude-haiku-4-5")
        return ChatAnthropic(model=name, temperature=temperature, timeout=120, max_tokens=4096), name
    raise RuntimeError("No API key: add OPENAI_API_KEY or ANTHROPIC_API_KEY to final_project/.env")


def hosted_llm(temperature: float = 0.0):
    """Return (chat_model, label) for the self-hosted model (Ollama, OpenAI-compatible API)."""
    base = os.getenv("HOSTED_LLM_BASE_URL")
    if not base:
        raise RuntimeError("No hosted model: set HOSTED_LLM_BASE_URL (e.g. http://localhost:11434/v1)")
    from langchain_openai import ChatOpenAI
    name = os.getenv("HOSTED_LLM_MODEL", "qwen2.5:14b")
    return ChatOpenAI(model=name, base_url=base, api_key="ollama", temperature=temperature,
                      timeout=600), name


def timed_invoke(llm, messages, label: str = "") -> dict:
    """Invoke once and record text, wall time, token counts and estimated cost."""
    t0 = time.perf_counter()
    msg = llm.invoke(messages)
    secs = time.perf_counter() - t0
    usage = getattr(msg, "usage_metadata", None) or {}
    tin, tout = usage.get("input_tokens", 0), usage.get("output_tokens", 0)
    price = next((p for k, p in PRICES.items() if label.startswith(k)), None)
    cost = (tin * price[0] + tout * price[1]) / 1e6 if price else 0.0
    return {"model": label, "text": msg.content if isinstance(msg.content, str) else str(msg.content),
            "seconds": round(secs, 2), "input_tokens": tin, "output_tokens": tout,
            "cost_usd": round(cost, 6)}
