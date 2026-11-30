"""Stage 1 (chain from memory) and Stage 2 (retrieval) prompts, plus the scorer.

Both stages ask for the same JSON so the outputs can be scored the same way, on
both models. The finding-type ids are NOT shown to the model: it sees only what
a scanner printed (title, target, evidence).
"""
from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path

from langchain_core.prompts import ChatPromptTemplate

HERE = Path(__file__).resolve().parent

JSON_SPEC = """Return ONLY a JSON object, no prose before or after it:
{"findings": [{"n": <number>, "owasp": "<OWASP Top 10:2021 id, e.g. A05:2021>",
  "cwe": "<one CWE id, e.g. CWE-693>", "severity": "<High|Medium|Low|Info>",
  "cves": [<CVE ids that apply to this finding, [] if none>],
  "fix": "<one sentence>"%s}],
 "summary": "<3-5 sentence report for the lab owner>"}"""

STAGE1_PROMPT = ChatPromptTemplate.from_messages([
    ("system", "You are a web application security analyst writing up an authorized scan of "
               "a training lab. Classify every finding."),
    ("user", "Findings from the scanners:\n{findings}\n\n" + JSON_SPEC.replace("%s", "")
             .replace("{", "{{").replace("}", "}}")),
])

STAGE2_PROMPT = ChatPromptTemplate.from_messages([
    ("system", "You are a web application security analyst writing up an authorized scan of "
               "a training lab. Use ONLY the retrieved knowledge-base entries below for OWASP, "
               "CWE, severity, CVEs and fixes. If a finding's entry is NO KB MATCH, set owasp and "
               "cwe to \"GAP\", cves to [], and say it needs research. Never add an identifier "
               "that is not in its entry.\n\n# Retrieved knowledge-base entries\n{context}"),
    ("user", "Findings from the scanners (each with the entry retrieved for it):\n{findings}\n\n"
             + JSON_SPEC.replace("%s", ', "source": "<KB entry title, or GAP>"')
             .replace("{", "{{").replace("}", "}}")),
])


# Service side (Partner A): same JSON and scorer; the analyst role and the severity scale differ
# (the service KB has a Critical level for unauthenticated remote code execution).
SERVICE_JSON_SPEC = JSON_SPEC.replace("<High|Medium|Low|Info>", "<Critical|High|Medium|Low|Info>")
_SVC_ROLE = ("You are a network security analyst writing up an authorized scan of the network "
             "services (FTP, SSH, telnet, SMB, mail, databases, IRC, VNC, TLS) of a training lab. ")

SERVICE_STAGE1_PROMPT = ChatPromptTemplate.from_messages([
    ("system", _SVC_ROLE + "Classify every finding."),
    ("user", "Findings from the scanners:\n{findings}\n\n" + SERVICE_JSON_SPEC.replace("%s", "")
             .replace("{", "{{").replace("}", "}}")),
])

SERVICE_STAGE2_PROMPT = ChatPromptTemplate.from_messages([
    ("system", _SVC_ROLE + "Use ONLY the retrieved knowledge-base entries below for OWASP, "
               "CWE, severity, CVEs and fixes. If a finding's entry is NO KB MATCH, set owasp and "
               "cwe to \"GAP\", cves to [], and say it needs research. Never add an identifier "
               "that is not in its entry.\n\n# Retrieved knowledge-base entries\n{context}"),
    ("user", "Findings from the scanners (each with the entry retrieved for it):\n{findings}\n\n"
             + SERVICE_JSON_SPEC.replace("%s", ', "source": "<KB entry title, or GAP>"')
             .replace("{", "{{").replace("}", "}}")),
])


def findings_block(findings: list[dict], matches: list[str] | None = None) -> str:
    lines = []
    for n, f in enumerate(findings, 1):
        line = f"{n}. [{f['target']}] {f['title']} | evidence: {f['evidence'][:220]}"
        if matches:
            line += f"\n   -> retrieved entry: {matches[n - 1]}"
        lines.append(line)
    return "\n".join(lines)


def stage2_inputs(findings: list[dict], grounding_rows: list[dict], entries) -> dict:
    """Context = each retrieved entry once (numbered), and each finding's match."""
    by_title = {e.title: e for e in entries}
    used, matches = [], []
    for row in grounding_rows:
        if row["status"] == "grounded":
            if row["retrieved"] not in used:
                used.append(row["retrieved"])
            matches.append(f"E{used.index(row['retrieved']) + 1} {row['retrieved']}")
        else:
            matches.append("NO KB MATCH")
    context = "\n\n".join(f"[E{i}] ## {by_title[t].text}" for i, t in enumerate(used, 1))
    return {"context": context, "findings": findings_block(findings, matches)}


# ---------------------------------------------------------------- scoring
def parse_json(text: str) -> dict | None:
    t = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    i, j = t.find("{"), t.rfind("}")
    if i < 0 or j < 0:
        return None
    try:
        return json.loads(t[i:j + 1])
    except json.JSONDecodeError:
        return _salvage(t)


def _salvage(t: str) -> dict | None:
    """Recover per-finding fields from almost-JSON (e.g. an unescaped quote inside a
    string). Each finding object is matched on its "n" and the fields are read with
    regexes. The result is marked so the report can say the model's JSON was invalid."""
    found = []
    for m in re.finditer(r'\{\s*"n"\s*:\s*(\d+)(.*?)(?=\{\s*"n"\s*:|\]\s*,\s*"summary"|\Z)', t, re.S):
        body = m.group(2)
        get = lambda k: (re.search(rf'"{k}"\s*:\s*"([^"]*)"', body) or [None, ""])[1]
        cves = re.search(r'"cves"\s*:\s*\[(.*?)\]', body, re.S)
        found.append({"n": int(m.group(1)), "owasp": get("owasp"), "cwe": get("cwe"),
                      "severity": get("severity"),
                      "cves": re.findall(r"CVE-\d{4}-\d+", cves.group(1)) if cves else [],
                      "source": (re.search(r'"source"\s*:\s*"(.*)"\s*\}', body, re.S) or [None, ""])[1]})
    if not found:
        return None
    summ = re.search(r'"summary"\s*:\s*"(.*)"\s*\}\s*$', t, re.S)
    return {"findings": found, "summary": summ.group(1) if summ else "", "_salvaged": True}


def _owasp_set(entry) -> set[str]:
    return set(re.findall(r"A\d\d", entry.fields.get("owasp", "") + " " + entry.fields.get("owasp_alt", "")))


def _cwe_set(entry) -> set[str]:
    return set(re.findall(r"CWE-\d+", entry.fields.get("cwe", "") + " " + entry.fields.get("cwe_alt", "")))


_NVD_CACHE = HERE / "results" / "nvd_cache.json"


def nvd_exists(cve: str) -> bool | None:
    """Does NVD know this CVE id? Cached; None if NVD could not be reached."""
    cache = json.loads(_NVD_CACHE.read_text()) if _NVD_CACHE.exists() else {}
    if cve in cache:
        return cache[cve]
    try:
        with urllib.request.urlopen(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}", timeout=20) as r:
            ok = json.load(r).get("totalResults", 0) > 0
    except Exception:
        return None
    cache[cve] = ok
    _NVD_CACHE.parent.mkdir(exist_ok=True)
    _NVD_CACHE.write_text(json.dumps(cache, indent=1))
    time.sleep(6.5)                       # NVD allows 5 requests / 30 s without a key
    return ok


_NVD_STATUS = HERE / "results" / "nvd_status.json"


def nvd_rejected(cve: str) -> bool | None:
    """Is this CVE id REJECTED on NVD (it exists as a record, but must not be cited)?
    Cached separately from nvd_exists; None if NVD could not be reached."""
    cache = json.loads(_NVD_STATUS.read_text()) if _NVD_STATUS.exists() else {}
    if cve not in cache:
        try:
            with urllib.request.urlopen(
                    f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}", timeout=20) as r:
                vulns = json.load(r).get("vulnerabilities", [])
        except Exception:
            return None
        cache[cve] = vulns[0]["cve"].get("vulnStatus", "") if vulns else "not found"
        _NVD_STATUS.write_text(json.dumps(cache, indent=1))
        time.sleep(6.5)
    return cache[cve] == "Rejected"


def score(text: str, findings: list[dict], entry_for_type: dict, check_nvd: bool = True) -> dict:
    """Compare a model's JSON with the KB's verified mapping for each finding type."""
    data = parse_json(text)
    if not data or "findings" not in data:
        return {"parsed": False, "rows": [], "summary": {"parsed": False}}
    got = {int(x.get("n", 0)): x for x in data["findings"] if str(x.get("n", "")).isdigit()}
    rows = []
    for n, f in enumerate(findings, 1):
        e = entry_for_type[f["type"]]
        x = got.get(n, {})
        owasp = re.findall(r"A\d\d", str(x.get("owasp", "")))
        cwe = re.findall(r"CWE-\d+", str(x.get("cwe", "")))
        cves = [c.upper() for c in x.get("cves", []) or [] if isinstance(c, str)]
        kb_cves = set(re.findall(r"CVE-\d{4}-\d+", e.fields.get("cves", "")))
        cve_status = {}
        for c in cves:
            if c in kb_cves:
                cve_status[c] = "verified (in KB, checked on NVD)"
            else:
                ex = nvd_exists(c) if check_nvd else None
                rejected = bool(ex) and nvd_rejected(c)
                cve_status[c] = ("DOES NOT EXIST on NVD (invented)" if ex is False else
                                 "REJECTED on NVD (must not be cited)" if rejected else
                                 "exists on NVD but not verified for this finding" if ex else
                                 "unverified (NVD not checked)")
        rows.append({
            "n": n, "type": f["type"], "title": f["title"][:70],
            "model_owasp": x.get("owasp", "-"), "model_cwe": x.get("cwe", "-"),
            "model_severity": x.get("severity", "-"), "model_cves": cves,
            "owasp_ok": bool(owasp) and owasp[0] in _owasp_set(e),
            "cwe_ok": bool(cwe) and cwe[0] in _cwe_set(e),
            "severity_ok": str(x.get("severity", "")).strip().lower() == e.fields.get("severity", "").lower(),
            "cve_status": cve_status,
            "missed_kb_cves": sorted(kb_cves - set(cves)),
            "answered": n in got,
        })
    N = len(rows)
    claimed = [s for r in rows for s in r["cve_status"].values()]
    summary = {
        "parsed": True, "valid_json": not data.get("_salvaged", False),
        "findings": N, "answered": sum(r["answered"] for r in rows),
        "owasp_correct": sum(r["owasp_ok"] for r in rows),
        "cwe_correct": sum(r["cwe_ok"] for r in rows),
        "severity_match": sum(r["severity_ok"] for r in rows),
        "cves_claimed": len(claimed),
        "cves_verified": sum(s.startswith("verified") for s in claimed),
        "cves_unverified": sum(not s.startswith("verified") for s in claimed),
        "cves_invented": sum("invented" in s for s in claimed),
        "cves_rejected": sum("REJECTED" in s for s in claimed),
    }
    summary.update(score_by_source(data, findings, entry_for_type))
    return {"parsed": True, "rows": rows, "summary": summary, "report": data.get("summary", "")}


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(s).lower()).strip()


def score_by_source(data: dict, findings: list[dict], entry_for_type: dict) -> dict:
    """Second, looser score for Stage 2 answers: match each answer to a finding TYPE by the
    knowledge-base entry it names in "source", ignoring its "n". This separates "the content
    is right" from "it kept one item per finding as instructed" (a model that merges duplicate
    findings and renumbers fails the strict score above but may pass this one)."""
    items = [x for x in data.get("findings", []) if x.get("source")]
    if not items:
        return {}
    types = sorted({f["type"] for f in findings})
    ok_o = ok_c = covered = 0
    for t in types:
        e = entry_for_type[t]
        title = _norm(e.title)
        match = next((x for x in items if _norm(x["source"]) and
                      (_norm(x["source"]) in title or title in _norm(x["source"]))), None)
        if not match:
            continue
        covered += 1
        o = re.findall(r"A\d\d", str(match.get("owasp", "")))
        c = re.findall(r"CWE-\d+", str(match.get("cwe", "")))
        ok_o += bool(o) and o[0] in _owasp_set(e)
        ok_c += bool(c) and c[0] in _cwe_set(e)
    return {"items_returned": len(data.get("findings", [])), "types": len(types),
            "types_answered_by_source": covered,
            "owasp_correct_by_source": ok_o, "cwe_correct_by_source": ok_c}
