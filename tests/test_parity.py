"""Upstream-parity features: skill installer, third-party SDK calls, repository hygiene, XLSX/IPv4,
bounded git history, JS manifests, source currency and open items."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

from helpers import RAW_VALUES, SAMPLE, findings, sample_scope, write_tree

from privacy_agent.cli import main
from privacy_agent.collect import collect
from privacy_agent.engine import run_audit
from privacy_agent.report import to_json, to_markdown, validate_report
from privacy_agent.safety import mask_text
from privacy_agent.scanners import manifests, pii, repo
from privacy_agent.scanners.python_ai import PythonAIScanner
from privacy_agent.skills_install import InstallError, available, install, target_dir

NOW = "2026-12-11T00:00:00+00:00"
HAS_GIT = shutil.which("git") is not None


def cli(*args):
    out = io.StringIO()
    with redirect_stdout(out):
        code = main(list(args))
    return code, out.getvalue()


class SkillInstallerTests(unittest.TestCase):
    def test_bundled_skills(self):
        self.assertEqual(set(available()), {"privacy-audit", "eu-audit", "california-audit", "china-audit", "saudi-audit"})

    def test_agent_locations(self):
        h, p = os.path.abspath("/home/u"), os.path.abspath("/work/proj")
        self.assertEqual(target_dir("claude", "user", home=h), os.path.join(h, ".claude", "skills"))
        self.assertEqual(target_dir("claude", "project", project=p), os.path.join(p, ".claude", "skills"))
        self.assertEqual(target_dir("codex", "user", home=h), os.path.join(h, ".agents", "skills"))
        self.assertEqual(target_dir("agents", "project", project=p), os.path.join(p, ".agents", "skills"))
        self.assertEqual(target_dir(dest="x"), os.path.abspath("x"))
        with self.assertRaises(InstallError):
            target_dir("vim")

    def test_install_refuses_overwrite_and_force_replaces(self):
        with tempfile.TemporaryDirectory() as d:
            done = install(d, ["eu-audit"])
            self.assertTrue(os.path.isfile(os.path.join(done[0], "SKILL.md")))
            with self.assertRaises(InstallError):
                install(d, ["eu-audit"])
            with open(os.path.join(done[0], "SKILL.md"), "w") as fh:
                fh.write("stale")
            install(d, ["eu-audit"], force=True)
            with open(os.path.join(done[0], "SKILL.md"), encoding="utf-8") as fh:
                self.assertTrue(fh.read().startswith("---\nname: eu-audit"))
            with self.assertRaises(InstallError):
                install(d, ["nope"])

    def test_force_removes_symlink_not_its_target(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as other:
            keep = os.path.join(other, "keep.txt")
            with open(keep, "w") as fh:
                fh.write("x")
            try:
                os.symlink(other, os.path.join(d, "eu-audit"), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not permitted")
            install(d, ["eu-audit"], force=True)
            self.assertTrue(os.path.isfile(keep))
            self.assertFalse(os.path.islink(os.path.join(d, "eu-audit")))

    def test_cli_install_all(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = cli("skills", "install", "--dest", d)
            self.assertEqual(code, 0)
            self.assertEqual(sorted(os.listdir(d)), sorted(available()))
            self.assertEqual(cli("skills", "install", "--dest", d)[0], 2)   # no silent overwrite
            code, out = cli("packs", "path", "saudi_arabia")
            self.assertTrue(os.path.isfile(os.path.join(out.strip(), "references", "sectors", "sama.md")))


class ServiceCallTests(unittest.TestCase):
    SRC = ('import sentry_sdk\nimport posthog\nfrom twilio.rest import Client\n'
           'sentry_sdk.init(dsn="https://k@o1.ingest.sentry.io/1", send_default_pii={pii})\n'
           'sms = Client("sid", "tok")\n'
           'def signup(user_email, phone, plan):\n'
           '    posthog.capture(distinct_id=user_email, event="signup", properties={{"plan": plan}})\n'
           '    sms.messages.create(to=phone, body="welcome")\n')

    def test_detection(self):
        ev = PythonAIScanner().scan("a.py", self.SRC.format(pii="True"))
        calls = {e.attributes["provider"]: e for e in ev if e.kind == "service_call"}
        self.assertEqual(set(calls), {"Sentry", "PostHog", "Twilio"})
        self.assertIn("personal_data_field:send_default_pii", calls["Sentry"].attributes["data_labels"])
        self.assertIn("personal_data_field:user_email", calls["PostHog"].attributes["data_labels"])
        safe = PythonAIScanner().scan("a.py", self.SRC.format(pii="False"))
        sentry = [e for e in safe if e.kind == "service_call" and e.attributes["provider"] == "Sentry"][0]
        self.assertEqual(sentry.attributes["data_labels"], [])

    def test_services_feed_provider_rules(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"app.py": self.SRC.format(pii="True")})
            s = sample_scope()
            s["providers"], s["documents"], s["data_stores"] = [], [], []
            r = run_audit(d, s, now=NOW)
            self.assertEqual(validate_report(r), [])
            nodes = {n["label"]: n for n in r["flows"]["nodes"]}
            self.assertEqual(nodes["PostHog"]["type"], "external_service")
            subjects = {f["subject"] for f in findings(r, rule_id="EU-GDPR-PROC-01")}
            self.assertTrue({"Sentry", "PostHog", "Twilio"} <= subjects)


class RepositoryHygieneTests(unittest.TestCase):
    def test_dumps_governance_env(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"db/backup.sql": "INSERT INTO t VALUES (1);\n", "data/app.sqlite": b"\x00SQLite",
                           "docs/privacy-policy.md": "x", "docs/data-transfer-assessment.pdf": b"%PDF\x00",
                           "docs/transferring-files.md": "x", ".env": "K=v\n"})
            col = collect(d, {"schema_version": "1"})
            dumps = {e.location["path"] for e in col.by_kind("data_dump_file")}
            self.assertEqual(dumps, {"db/backup.sql", "data/app.sqlite"})
            gov = {e.location["path"] for e in col.by_kind("governance_doc_candidate")}
            self.assertEqual(gov, {"docs/privacy-policy.md", "docs/data-transfer-assessment.pdf"})
            self.assertEqual([e.location["path"] for e in col.by_kind("env_not_ignored")], [".env"])
            write_tree(d, {".gitignore": ".env\n"})
            self.assertEqual(collect(d, {"schema_version": "1"}).by_kind("env_not_ignored"), [])

    def test_xlsx_scanned_with_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "customers.xlsx")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("xl/sharedStrings.xml",
                           '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                           '<si><t>national_id</t></si><si><t>1084729357</t></si><si><t>a.b@corp.invalid</t></si></sst>')
            col = collect(d, {"schema_version": "1"})
            ev = [e for e in col.by_kind("pii_match") if e.location["path"] == "customers.xlsx"]
            self.assertEqual(ev[0].attributes["counts"].get("saudi_national_id"), 1)
            self.assertNotIn("1084729357", json.dumps([e.to_dict() for e in col.evidence]))

    def test_ipv4_detection_and_masking(self):
        types = [t for t, _, _ in pii.classify("client 81.2.69.160 local 10.0.0.1 doc 203.0.113.9 v1.2.3")]
        self.assertEqual(types, ["ipv4"])
        self.assertNotIn("81.2.69.160", mask_text("ip=81.2.69.160"))

    def test_package_json_candidates(self):
        ev = manifests.scan_file("web/package.json",
                                 '{"dependencies": {"@sentry/nextjs": "1", "react": "18"}, "devDependencies": {"openai": "4"}}')
        self.assertEqual({e.attributes["service"] for e in ev}, {"Sentry", "OpenAI"})
        self.assertTrue(all(e.basis == "inferred" and "not proof" in e.summary for e in ev))
        self.assertEqual(manifests.scan_file("node_modules/x/package.json", '{"dependencies": {"openai": "1"}}'), [])

    def test_sample_report_section(self):
        r = run_audit(SAMPLE, sample_scope(), now=NOW)
        obs = r["repository_observations"]
        self.assertTrue(any(o["level"] == "action" and "data/sample_tickets.csv" in o["observation"] for o in obs))
        self.assertTrue(all(o["category"] == "engineering_recommendation" for o in obs))
        md = to_markdown(r)
        self.assertIn("Repository hygiene", md)
        for raw in RAW_VALUES:
            self.assertNotIn(raw, md)


@unittest.skipUnless(HAS_GIT, "git not installed")
class GitHistoryTests(unittest.TestCase):
    def git(self, d, *args):
        subprocess.run(["git", "-C", d, "-c", "user.email=t@t.invalid", "-c", "user.name=t", *args],
                       check=True, capture_output=True)

    def test_history_finds_removed_values_and_ignores_hostile_config(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "PWNED")
            self.git(d, "init", "-q")
            write_tree(d, {"export.csv": "email,national_id\nlayla.synthetic@example-corp.invalid,1084729357\n",
                           "cfg.py": "api_key = 'realsecretvalue123'\n"})
            self.git(d, "add", "-A")
            self.git(d, "commit", "-q", "-m", "add")
            os.remove(os.path.join(d, "export.csv"))
            os.remove(os.path.join(d, "cfg.py"))
            self.git(d, "add", "-A")
            self.git(d, "commit", "-q", "-m", "remove")
            # hostile repository configuration: must not run during scanning
            cmd = f'{sys.executable} -c "open(r\'{marker}\', \'w\').write(\'x\')"'
            self.git(d, "config", "diff.external", cmd)
            self.git(d, "config", "diff.evil.textconv", cmd)
            write_tree(d, {".gitattributes": "*.csv diff=evil\n"})
            self.assertEqual(collect(d, {"schema_version": "1"}).by_kind("pii_match"), [])   # history off by default
            col = collect(d, {"schema_version": "1"}, git_history=10)
            self.assertFalse(os.path.exists(marker))
            self.assertEqual(col.git_history["commits_scanned"], 1)
            hits = {(e.kind, e.location["path"].split(":")[-1]) for e in col.evidence}
            self.assertIn(("pii_match", "export.csv"), hits)
            self.assertIn(("secret_match", "cfg.py"), hits)
            blob = json.dumps([e.to_dict() for e in col.evidence])
            for raw in ("1084729357", "layla.synthetic", "realsecretvalue123"):
                self.assertNotIn(raw, blob)

    def test_not_a_repository(self):
        with tempfile.TemporaryDirectory() as d:
            ev, info = repo.scan_git_history(d, 5)
            self.assertEqual(ev, [])
            self.assertIn("failed", info["status"])


class CurrencyAndOpenItemTests(unittest.TestCase):
    def test_source_currency(self):
        r = run_audit(SAMPLE, sample_scope(), now="2027-12-01T00:00:00+00:00")
        cur = {(c["pack_id"], s["source_id"]): s for c in r["coverage"]["packs"] for s in c["source_currency"]}
        self.assertEqual(cur[("eu", "gdpr")]["status"], "never reviewed")
        self.assertEqual(cur[("china", "pipl")]["status"], "stale")
        r2 = run_audit(SAMPLE, sample_scope(), now=NOW)
        cur2 = {(c["pack_id"], s["source_id"]): s for c in r2["coverage"]["packs"] for s in c["source_currency"]}
        self.assertEqual((cur2[("china", "pipl")]["status"], cur2[("china", "pipl")]["age_days"]), ("current", 0))
        self.assertIn("Source currency", to_markdown(r))

    def test_open_items_deduplicated_and_traceable(self):
        r = run_audit(SAMPLE, sample_scope(), now=NOW)
        items = [i["item"] for i in r["open_items"]]
        self.assertEqual(len(items), len(set(items)))
        self.assertFalse(any(i.startswith("Retention period for") for i in items))   # merged wording
        rules = {f["rule_id"] for p in r["packs"] for f in p["findings"]}
        for it in r["open_items"]:
            self.assertTrue(set(it["rule_ids"]) <= rules)
        top = r["open_items"][0]
        self.assertEqual(len(top["packs"]), 4)          # shared evidence: one input resolves four packs
        self.assertNotIn('"score"', to_json(r).lower())


if __name__ == "__main__":
    unittest.main()
