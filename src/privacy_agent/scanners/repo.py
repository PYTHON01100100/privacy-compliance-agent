"""Repository-level checks adapted from AliCreating/PDPL (MIT, pdpl-audit contributors):
committed data dumps and governance-document candidates (``detect_stack.py``), spreadsheet
reading (``scan_pii.py`` ``read_xlsx_text``) and bounded git-history scanning (``scan_pii.py``
``scan_git`` / ``scan_secrets.sh``). Changes: bounded reads, hardened git invocation, masked
aggregated evidence, history scanning is opt-in.
"""
from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import zipfile
from typing import Dict, Iterable, List, Optional, Tuple
from xml.etree import ElementTree

from ..models import Evidence
from ..safety import DEFAULT_EXCLUDED_DIRS, is_sensitive_file, mask_value
from . import pii, secrets

DUMP_EXT = (".sql", ".dump", ".bak", ".sqlite", ".sqlite3", ".db")
# upstream GOV_DOCS name hints
GOV_DOC_HINTS = ("privacy", "retention", "ropa", "records-of-processing", "dpia", "impact-assessment", "incident",
                 "breach", "dpa", "data-processing", "subprocessor", "sub-processor", "transfer", "scc")
GOV_DOC_EXT = (".md", ".mdx", ".txt", ".pdf", ".docx", ".html", ".rst")
XLSX_MAX_UNCOMPRESSED = 20_000_000
GIT_MAX_OUTPUT = 50_000_000


def dump_files(paths: Iterable[str]) -> List[Evidence]:
    out = []
    for rel in sorted(set(paths)):
        if rel.lower().endswith(DUMP_EXT):
            out.append(Evidence(kind="data_dump_file", origin="static_scan", basis="observed", confidence="medium",
                                summary=f"Database dump/backup-like file in repository: {rel}",
                                location={"path": rel}, attributes={"note": "Contents not inspected unless text."}))
    return out


def governance_candidates(paths: Iterable[str]) -> List[Evidence]:
    out = []
    for rel in sorted(set(paths)):
        low = rel.lower()
        base = os.path.basename(low)
        if not base.endswith(GOV_DOC_EXT) or "/node_modules/" in low:
            continue
        hits = [h for h in GOV_DOC_HINTS if re.search(rf"(^|[^a-z]){re.escape(h)}([^a-z]|$)", base)]
        if hits:
            out.append(Evidence(kind="governance_doc_candidate", origin="static_scan", basis="observed",
                                confidence="low", summary=f"Possible governance document by file name: {rel}",
                                location={"path": rel},
                                attributes={"name_hints": hits,
                                            "note": "Not read or reviewed. Declare it in the scope profile documents[] "
                                                    "if it should count as evidence."}))
    return out


def env_ignore_status(root: str, sensitive: Iterable[str]) -> List[Evidence]:
    """.env-style files present but not matched by the root .gitignore (upstream SC-03)."""
    envs = [p for p in sensitive if os.path.basename(p).lower().startswith(".env")]
    if not envs:
        return []
    patterns: List[str] = []
    gi = os.path.join(root, ".gitignore")
    if os.path.isfile(gi) and not os.path.islink(gi) and os.path.getsize(gi) < 1_000_000:
        with open(gi, encoding="utf-8", errors="replace") as fh:
            patterns = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    out = []
    for rel in envs:
        base = os.path.basename(rel)
        ignored, negated = False, False
        for pat in patterns:
            neg = pat.startswith("!")
            p = pat[1:] if neg else pat
            p = p.lstrip("/")
            if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(base, p):
                ignored, negated = (not neg), neg
        if not ignored:
            out.append(Evidence(kind="env_not_ignored", origin="configuration", basis="observed", confidence="medium",
                                summary=f"{rel} is present and not ignored by the root .gitignore"
                                        + (" (explicitly re-included)" if negated else ""),
                                location={"path": rel},
                                attributes={"note": "Only the root .gitignore is checked; nested ignore files and "
                                                    "whether git tracks the file are not checked. Contents not opened."}))
    return out


def read_xlsx_text(path: str, max_bytes: int) -> Optional[str]:
    """Shared strings and sheet cell values, with size limits (upstream read_xlsx_text)."""
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        with zipfile.ZipFile(path) as z:
            members = [i for i in z.infolist()
                       if i.filename.startswith(("xl/sharedStrings", "xl/worksheets/sheet"))]
            if sum(i.file_size for i in members) > XLSX_MAX_UNCOMPRESSED:
                return None
            texts = []
            for i in members:
                try:
                    root = ElementTree.fromstring(z.read(i))
                except ElementTree.ParseError:
                    continue
                for el in root.iter():
                    if el.text and el.tag.endswith(("}t", "}v")):
                        texts.append(el.text)
            return "\n".join(texts)
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return None


def _is_data_path(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    return ext in pii.DATA_EXT and ext not in (".py", ".md")


def scan_git_history(root: str, commits: int, extra_excludes: Optional[List[str]] = None) -> Tuple[List[Evidence], Dict]:
    """Personal data and secrets in lines *added* in the last ``commits`` commits (opt-in).

    git is run with external diff drivers, textconv filters, fsmonitor and pagers disabled, and
    system config ignored, so repository configuration cannot make it run other programs.
    """
    info: Dict = {"requested_commits": commits, "commits_scanned": 0, "status": "ok"}
    if commits <= 0:
        info["status"] = "disabled"
        return [], info
    cmd = ["git", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "diff.external=",
           "-C", root, "log", "-p", "-n", str(int(commits)), "--no-color",
           "--no-ext-diff", "--no-textconv", "--format=commit %h", "--diff-filter=AM", "--", "."]
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat",
           "GIT_EXTERNAL_DIFF": ""}
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=300, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["status"] = f"unavailable ({exc.__class__.__name__})"
        return [], info
    if proc.returncode != 0:
        info["status"] = "git log failed (not a repository, or git refused it)"
        return [], info
    raw = proc.stdout[:GIT_MAX_OUTPUT]
    info["truncated"] = len(proc.stdout) > GIT_MAX_OUTPUT
    text = raw.decode("utf-8", errors="replace")
    agg: Dict[Tuple[str, str], Dict] = {}
    commit, path = None, None
    seen_commits = set()
    excludes = extra_excludes or []
    for line in text.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1]
            seen_commits.add(commit)
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("+") and path and commit:
            parts = path.split("/")
            if any(p in DEFAULT_EXCLUDED_DIRS for p in parts[:-1]) or is_sensitive_file(parts[-1]) \
                    or path.endswith((".lock", "package-lock.json")) \
                    or any(fnmatch.fnmatch(path, e) for e in excludes):
                continue
            body = line[1:]
            a = agg.setdefault((commit, path), {"counts": {}, "likely_test_counts": {}, "samples": {}, "secrets": set()})
            for typ, val, test in pii.classify(body):
                bucket = a["likely_test_counts"] if test else a["counts"]
                bucket[typ] = bucket.get(typ, 0) + 1
                if not test:
                    s = a["samples"].setdefault(typ, [])
                    if len(s) < 2 and mask_value(val) not in s:
                        s.append(mask_value(val))
            for typ, rx in secrets.PATTERNS:
                m = rx.search(body)
                if m and not secrets._PLACEHOLDER.search(m.group(0)):
                    a["secrets"].add(typ)
    info["commits_scanned"] = len(seen_commits)
    out = []
    for (commit, path), a in sorted(agg.items()):
        loc = {"path": f"git:{commit}:{path}"}
        if a["counts"] or a["likely_test_counts"]:
            out.append(Evidence(kind="pii_match", origin="static_scan", basis="observed", confidence="medium",
                                summary=f"{sum(a['counts'].values())} personal-data-like value(s) added in commit {commit} to {path}",
                                location=loc, attributes={"counts": a["counts"], "likely_test_counts": a["likely_test_counts"],
                                                          "masked_samples": a["samples"],
                                                          "data_file": _is_data_path(path),
                                                          "git_history": True}))
        for typ in sorted(a["secrets"]):
            out.append(Evidence(kind="secret_match", origin="static_scan", basis="observed", confidence="medium",
                                summary=f"Possible {typ} added in commit {commit} to {path} (value withheld)",
                                location=loc, attributes={"secret_type": typ, "value": "withheld", "git_history": True}))
    return out, info
