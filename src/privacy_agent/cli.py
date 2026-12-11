"""Command-line interface. All commands run locally and make no network calls."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .packs import PackError, available_packs, load_pack, load_packs, pack_path
from .report import to_json, to_markdown, validate_report
from .safety import DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES, ScanLimits, ScanRootError, mask_text
from .scope import ScopeError, load_scope, save_scope, template, unanswered_questions
from .ci import ConfigError
from .patches import PatchError
from .skills_install import InstallError


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def cmd_audit(a) -> int:
    from .engine import run_audit
    scope = load_scope(a.scope)
    limits = ScanLimits(max_file_bytes=a.max_file_bytes, max_files=a.max_files)
    report = run_audit(a.target, scope, a.packs.split(",") if a.packs else None, limits=limits,
                       excludes=a.exclude or [], git_history=a.git_history)
    errs = validate_report(report)
    if errs:
        print("internal error: report failed validation: " + "; ".join(errs[:5]), file=sys.stderr)
        return 3
    os.makedirs(a.out, exist_ok=True)
    formats = a.format.split(",")
    written = []
    if "json" in formats:
        p = os.path.join(a.out, "privacy-report.json")
        _write(p, to_json(report))
        written.append(p)
    if "md" in formats:
        p = os.path.join(a.out, "privacy-report.md")
        _write(p, to_markdown(report))
        written.append(p)
    if a.split_reports:
        from .report import split_report
        for pk in report["packs"]:
            sub = split_report(report, pk["pack_id"])
            if "json" in formats:
                p = os.path.join(a.out, f"privacy-report.{pk['pack_id']}.json")
                _write(p, to_json(sub))
                written.append(p)
            if "md" in formats:
                p = os.path.join(a.out, f"privacy-report.{pk['pack_id']}.md")
                _write(p, to_markdown(sub))
                written.append(p)
    for c in report["coverage"]["packs"]:
        o = c["finding_outcomes"]
        print(f"{c['pack_id']:14} applicability={c['applicability']:15} "
              + " ".join(f"{k.split()[0].lower()}{'_' + k.split()[1].lower() if len(k.split()) > 1 else ''}={v}" for k, v in o.items()))
    print(f"unanswered scope questions: {len(report['unanswered_questions'])}")
    for p in written:
        print(f"wrote {p}")
    return 0


def cmd_scope(a) -> int:
    if a.scope_cmd == "init":
        if os.path.exists(a.out) and not a.force:
            print(f"refusing to overwrite {a.out} (use --force)", file=sys.stderr)
            return 2
        save_scope(template(), a.out)
        print(f"wrote {a.out}")
        return 0
    scope = load_scope(a.file)
    if a.scope_cmd == "validate":
        print("scope profile is valid")
        return 0
    qs = unanswered_questions(load_packs(a.packs.split(",") if a.packs else None), scope)
    for q in qs:
        print(f"[{q['pack']}] {q['fact']}: {q['question']}")
    if not qs:
        print("no unanswered questions")
    return 0


def cmd_packs(a) -> int:
    if a.packs_cmd == "list":
        for p in load_packs(available_packs()):
            impl = sum(1 for r in p["rules"] if r["implemented"])
            statuses = sorted({r["review_status"] for r in p["rules"] if r["implemented"]})
            print(f"{p['pack_id']:14} v{p['pack_version']}  rules {impl}/{len(p['rules'])}  review: {', '.join(statuses)}")
        return 0
    if a.packs_cmd == "path":
        path = os.path.dirname(pack_path(a.pack_id))
        if not os.path.isdir(path):
            raise PackError(f"pack not found: {a.pack_id}")
        print(path)
        return 0
    if a.packs_cmd == "docs":
        from .packdocs import generate
        stale = []
        for path, text in generate(a.docs_dir).items():
            cur = None
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    cur = fh.read()
            if cur != text:
                stale.append(path)
                if not a.check:
                    _write(path, text)
        for path in stale:
            print(("outdated " if a.check else "wrote    ") + os.path.relpath(path))
        if not stale:
            print("pack documents are up to date")
        return 1 if (a.check and stale) else 0
    paths = a.paths or [pack_path(p) for p in available_packs()]
    bad = 0
    for p in paths:
        try:
            load_pack(p)
            print(f"ok      {os.path.basename(os.path.dirname(p))}/{os.path.basename(p)}")
        except PackError as exc:
            bad += 1
            print(f"invalid {exc}")
    return 1 if bad else 0


def _load_report(path):
    try:
        with open(path, encoding="utf-8") as fh:
            rep = json.load(fh)
    except (OSError, ValueError):
        raise ConfigError(f"cannot read report {os.path.basename(path)}") from None
    errs = validate_report(rep)
    if errs:
        raise ConfigError(f"report {os.path.basename(path)} failed validation: {errs[0]}")
    return rep


def cmd_baseline(a) -> int:
    from .ci import diff
    d = diff(_load_report(a.baseline), _load_report(a.current))
    if a.json:
        print(json.dumps(d, indent=2))
    else:
        print(" ".join(f"{k}={v}" for k, v in d["counts"].items()))
        for pc in d["pack_version_changes"]:
            print(f"rule pack {pc['pack_id']}: {pc['from']} -> {pc['to']}")
        for k in ("new", "changed", "resolved"):
            for x in d[k]:
                print(f"{k:9} {x['finding_id']} {x['rule_id']} ({x['cause']}) {mask_text(x['subject'])}")
    return 0


def cmd_ci(a) -> int:
    import datetime as _dt
    from .ci import diff, evaluate_gate, github_annotations, load_gate, load_suppressions, summary_markdown
    from .engine import run_audit
    scope = load_scope(a.scope)
    gate = load_gate(a.gate)
    today = a.today or _dt.date.today().isoformat()
    sups, warnings = load_suppressions(a.suppressions, today)
    report = run_audit(a.target, scope, a.packs.split(",") if a.packs else None, excludes=a.exclude or [])
    errs = validate_report(report)
    if errs:
        print("internal error: report failed validation", file=sys.stderr)
        return 3
    delta = diff(_load_report(a.baseline), report) if a.baseline else None
    result = evaluate_gate(report, gate, sups, delta)
    os.makedirs(a.out, exist_ok=True)
    _write(os.path.join(a.out, "privacy-report.json"), to_json(report))
    _write(os.path.join(a.out, "privacy-report.md"), to_markdown(report))
    _write(os.path.join(a.out, "ci-summary.json"), json.dumps({"delta": delta, "gate": result, "warnings": warnings}, indent=2))
    summary = summary_markdown(delta, result, warnings)
    _write(os.path.join(a.out, "ci-summary.md"), summary)
    print(summary)
    if a.annotations == "github":
        for line in github_annotations(report, result):
            print(line)
    return 1 if result["fail"] else 0


def cmd_patch(a) -> int:
    from .patches import suggest
    res = suggest(_load_report(a.report), a.target, a.finding)
    if a.out:
        _write(a.out, res["diff"])
        print(f"wrote {a.out}")
    else:
        print(res["diff"])
    print(f"expected effect: {res['expected_effect']}")
    for c in res["validation"]["checks"]:
        print(f"[{'ok' if c['passed'] else 'FAIL'}] {c['check']}")
    print(res["validation"]["note"])
    print("Review the diff before applying it (e.g. git apply). The target was not modified.")
    return 0 if res["validation"]["passed"] else 1


def cmd_draft(a) -> int:
    from .drafts import DRAFTS
    text = DRAFTS[a.kind](_load_report(a.report))
    if a.out:
        _write(a.out, text)
        print(f"wrote {a.out}")
    else:
        print(text)
    return 0


def cmd_skills(a) -> int:
    from .skills_install import available, install, target_dir
    if a.skills_cmd == "list":
        for name, desc in available().items():
            print(f"{name:18} {desc[:110]}")
        return 0
    target = target_dir(a.agent, a.scope, a.dest)
    done = install(target, a.only.split(",") if a.only else None, a.force)
    for d in done:
        print(f"installed {d}")
    print("Restart the agent session (or reload skills) to pick them up. The skills call the "
          "`privacy-agent` CLI, so keep this package installed in the environment the agent uses.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="privacy-agent", description=__doc__)
    ap.add_argument("--version", action="version", version=f"privacy-agent {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    au = sub.add_parser("audit", help="scan a project and write Markdown/JSON reports")
    au.add_argument("target", help="project directory to scan (code is parsed, never executed)")
    au.add_argument("--scope", required=True, help="scope profile JSON")
    au.add_argument("--out", default="privacy-agent-out", help="output directory (default: privacy-agent-out)")
    au.add_argument("--packs", help="comma-separated pack ids (default: eu,us_california,china,saudi_arabia)")
    au.add_argument("--format", default="md,json", help="md,json (default both)")
    au.add_argument("--exclude", action="append", help="glob of paths to exclude (repeatable)")
    au.add_argument("--git-history", type=int, default=0, metavar="N",
                    help="also scan lines added in the last N commits for personal data and secrets (default 0 = off)")
    au.add_argument("--split-reports", action="store_true",
                    help="also write one report per jurisdiction (same scan and evidence) for separate review")
    au.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    au.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    au.set_defaults(func=cmd_audit)

    sc = sub.add_parser("scope", help="create, validate or question a scope profile")
    scs = sc.add_subparsers(dest="scope_cmd", required=True)
    si = scs.add_parser("init")
    si.add_argument("--out", default="privacy-scope.json")
    si.add_argument("--force", action="store_true")
    sv = scs.add_parser("validate")
    sv.add_argument("file")
    sq = scs.add_parser("questions")
    sq.add_argument("file")
    sq.add_argument("--packs")
    sc.set_defaults(func=cmd_scope)

    pk = sub.add_parser("packs", help="list or validate jurisdiction packs")
    pks = pk.add_subparsers(dest="packs_cmd", required=True)
    pks.add_parser("list")
    pv = pks.add_parser("validate")
    pv.add_argument("paths", nargs="*")
    pp = pks.add_parser("path", help="print the folder of one jurisdiction (pack.json, README.md, references/)")
    pp.add_argument("pack_id")
    pd = pks.add_parser("docs", help="regenerate per-jurisdiction README.md files and the rule index")
    pd.add_argument("--docs-dir", default="docs", help="where to write rules.md (default: docs)")
    pd.add_argument("--check", action="store_true", help="only report outdated files (exit 1 if any)")
    pk.set_defaults(func=cmd_packs)

    bl = sub.add_parser("baseline", help="compare two JSON reports")
    bls = bl.add_subparsers(dest="baseline_cmd", required=True)
    bd = bls.add_parser("diff")
    bd.add_argument("--baseline", required=True)
    bd.add_argument("--current", required=True)
    bd.add_argument("--json", action="store_true")
    bl.set_defaults(func=cmd_baseline)

    ci = sub.add_parser("ci", help="audit + baseline diff + gate (report-only by default)")
    ci.add_argument("target")
    ci.add_argument("--scope", required=True)
    ci.add_argument("--out", default="privacy-agent-out")
    ci.add_argument("--packs")
    ci.add_argument("--exclude", action="append")
    ci.add_argument("--baseline", help="previous privacy-report.json")
    ci.add_argument("--gate", help="gate configuration JSON (default: report-only)")
    ci.add_argument("--suppressions", help="suppressions JSON (owner, reason, expires required)")
    ci.add_argument("--today", help="override today's date for suppression expiry (YYYY-MM-DD)")
    ci.add_argument("--annotations", choices=["none", "github"], default="none")
    ci.set_defaults(func=cmd_ci)

    pt = sub.add_parser("patch", help="propose a narrow remediation patch for a finding")
    pts = pt.add_subparsers(dest="patch_cmd", required=True)
    ps = pts.add_parser("suggest")
    ps.add_argument("--report", required=True)
    ps.add_argument("--target", required=True)
    ps.add_argument("--finding", required=True)
    ps.add_argument("--out", help="write the unified diff here")
    pt.set_defaults(func=cmd_patch)

    sk = sub.add_parser("skills", help="list or install the bundled agent skills (Claude Code, Codex, ...)")
    sks = sk.add_subparsers(dest="skills_cmd", required=True)
    sks.add_parser("list")
    si2 = sks.add_parser("install")
    si2.add_argument("--agent", default="claude", choices=["claude", "codex", "agents"],
                     help="claude -> .claude/skills; codex/agents -> .agents/skills (default: claude)")
    si2.add_argument("--scope", default="user", choices=["user", "project"],
                     help="user: your home folder; project: the current directory (default: user)")
    si2.add_argument("--dest", help="install into this folder instead (any other agent)")
    si2.add_argument("--only", help="comma-separated skill names (default: all)")
    si2.add_argument("--force", action="store_true", help="replace already installed skills")
    sk.set_defaults(func=cmd_skills)

    dr = sub.add_parser("draft", help="evidence-linked drafts: inventory, notice points, DSR plan")
    dr.add_argument("kind", choices=["inventory", "notice", "dsr-plan"])
    dr.add_argument("--report", required=True)
    dr.add_argument("--out")
    dr.set_defaults(func=cmd_draft)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    try:
        return a.func(a)
    except (ScopeError, PackError, ScanRootError, ConfigError, PatchError, InstallError) as exc:
        print(f"error: {mask_text(str(exc))}", file=sys.stderr)
        return 2
    except Exception as exc:  # never echo scanned content in tracebacks
        print(f"error: unexpected {exc.__class__.__name__}: {mask_text(str(exc))[:300]}", file=sys.stderr)
        if os.environ.get("PRIVACY_AGENT_DEBUG"):
            raise
        return 3


if __name__ == "__main__":
    sys.exit(main())
