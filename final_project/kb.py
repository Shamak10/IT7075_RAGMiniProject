"""Knowledge-base loading, retrieval and the grounded-or-gap coverage check.

A finding is GROUNDED when the top retrieved KB entry is the entry for that
finding's type (its `id:` line lists the type) and the similarity clears the
threshold. Otherwise it is a GAP, of one of two kinds:
  - "gap: no entry"       the KB has nothing for this finding type
  - "gap: retrieval miss" an entry exists, but retrieval returned another one
                          (or nothing above the threshold)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
WEB_KB = HERE / "web_security_kb.md"
WEB_KB_BASELINE = HERE / "kb_baseline" / "web_security_kb_course.md"
SERVICE_KB = HERE / "cve_knowledge_base.md"
SERVICE_KB_BASELINE = HERE / "kb_baseline" / "cve_knowledge_base_course.md"

# The course KB has no id lines. This is our reading of which finding type each
# of its 10 entries covers (title prefix -> ids), used only for the baseline.
BASELINE_IDS = {
    "Missing Strict-Transport-Security": ["missing-hsts"],
    "Missing Content-Security-Policy": ["missing-csp"],
    "Missing X-Frame-Options": ["missing-x-frame-options"],
    "Missing X-Content-Type-Options": ["missing-x-content-type-options"],
    "Server and technology version disclosure": ["server-version-disclosure", "technology-disclosure"],
    "Outdated PHP": ["outdated-php"],
    "Cleartext HTTP without TLS": ["cleartext-http"],
    "SQL Injection": ["sql-injection"],
    "Cross-Site Scripting": ["xss"],
    "Directory and resource exposure via robots.txt": ["robots-disclosure"],
    # course cve_knowledge_base.md (service side): only the version each entry names
    "vsftpd 2.3.4": ["vsftpd-234-backdoor"],
    "OpenSSH 7.2p2": ["openssh-user-enum"],        # its text covers "before 7.7"
    "Apache httpd 2.4.49": ["apache-path-traversal"],
    "Apache Log4j 2.14": ["log4shell"],
    "Samba 3.5.0": ["samba-sambacry"],             # 3.5.0 to 4.6.4 only, not Samba 3.0.20
    "Microsoft SMBv1": ["smbv1-eternalblue"],
    "ProFTPD 1.3.5": ["proftpd-mod-copy"],         # mod_copy, not ProFTPD 1.3.1
    "OpenSSL 1.0.1": ["openssl-heartbleed"],
    "MySQL 5.5": ["mysql-auth-bypass"],            # 5.1 to 5.6, not MySQL 5.0
    "Redis 4.0": ["redis-unauth"],
    "PHP-CGI": ["php-cgi-arg-injection"],
    "Telnet service": ["telnet-cleartext"],
}

FIELD_RE = re.compile(r"^(id|status|owasp|owasp_alt|cwe|cwe_alt|cves|severity|sources):\s*(.+)$")


@dataclass
class Entry:
    title: str
    text: str
    ids: list[str] = field(default_factory=list)
    fields: dict = field(default_factory=dict)
    kb: str = ""

    def short(self) -> str:
        f = self.fields
        bits = [f.get("owasp", ""), f.get("cwe", ""), f"severity {f['severity']}" if "severity" in f else ""]
        return f"{self.title} [{'; '.join(b for b in bits if b)}]"


def load_kb(path: Path | str, heading: str | None = None) -> list[Entry]:
    """Parse a Markdown KB. Our KBs use '## ' entries; the course files use '# '."""
    path = Path(path)
    text = path.read_text(encoding="utf8")
    if heading is None:
        heading = "## " if re.search(r"(?m)^## ", text) else "# "
    parts = re.split(rf"(?m)^{re.escape(heading)}", text)[1:]
    entries = []
    for part in parts:
        lines = part.strip().splitlines()
        title, body = lines[0].strip(), lines[1:]
        fields, prose = {}, []
        for line in body:
            m = FIELD_RE.match(line.strip())
            if m and not prose:
                fields[m.group(1)] = m.group(2).strip()
            else:
                prose.append(line)
        ids = [i.strip() for i in fields.get("id", "").split(",") if i.strip()]
        if not ids:
            ids = next((v for k, v in BASELINE_IDS.items() if title.startswith(k)), [])
        entries.append(Entry(title, part.strip(), ids, fields, path.name))
    return entries


def coverage_of_types(entries: list[Entry]) -> set[str]:
    return {i for e in entries for i in e.ids}


_MODEL = None


def _embedder():
    global _MODEL
    if _MODEL is None:
        from sentence_transformers import SentenceTransformer
        _MODEL = SentenceTransformer("all-MiniLM-L6-v2")
    return _MODEL


class Retriever:
    """Cosine-similarity retrieval over KB entries (all-MiniLM-L6-v2, local, no API)."""

    def __init__(self, entries: list[Entry]):
        self.entries = entries
        docs = [f"{e.title}. {e.text}" for e in entries]
        self.vecs = _embedder().encode(docs, normalize_embeddings=True)

    def search(self, query: str, k: int = 3) -> list[tuple[Entry, float]]:
        q = _embedder().encode([query], normalize_embeddings=True)[0]
        scores = self.vecs @ q
        order = scores.argsort()[::-1][:k]
        return [(self.entries[i], float(scores[i])) for i in order]


def finding_query(f: dict) -> str:
    return f"{f['title']}. Evidence: {f['evidence']}"


def ground(findings: list[dict], retriever: Retriever, threshold: float = 0.40) -> list[dict]:
    """Sort each finding into grounded or gap. Returns one row per finding."""
    known = coverage_of_types(retriever.entries)
    rows = []
    for n, f in enumerate(findings, 1):
        (top, score), *_ = retriever.search(finding_query(f), k=1)
        if f["type"] in top.ids and score >= threshold:
            status = "grounded"
        elif f["type"] in known:
            status = "gap: retrieval miss"
        else:
            status = "gap: no entry"
        rows.append({"n": n, "target": f["target"], "type": f["type"], "title": f["title"],
                     "retrieved": top.title, "score": round(score, 3), "status": status,
                     "owasp": top.fields.get("owasp", "") if status == "grounded" else "",
                     "cwe": top.fields.get("cwe", "") if status == "grounded" else "",
                     "severity": top.fields.get("severity", "") if status == "grounded" else ""})
    return rows


def lookup(retriever: Retriever, finding: str, threshold: float = 0.40) -> str:
    """Text answer for the MCP lookup tools: best entry, or an explicit no-match."""
    hits = retriever.search(finding, k=2)
    (top, score) = hits[0]
    if score < threshold:
        return (f"NO CONFIDENT MATCH (best: '{top.title}', similarity {score:.2f} < {threshold}). "
                f"Treat this finding as a GAP: do not invent a CVE, CWE or OWASP category for it.")
    alt = f"\n(next best: '{hits[1][0].title}', {hits[1][1]:.2f})" if len(hits) > 1 else ""
    return f"[{top.kb}] similarity {score:.2f}\n## {top.text}{alt}"
