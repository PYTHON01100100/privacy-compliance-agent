"""Per-jurisdiction split: pack folders, generated review docs, split reports, per-jurisdiction skills."""
import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stdout

from helpers import RAW_VALUES, ROOT, SAMPLE, sample_scope

from privacy_agent.cli import main
from privacy_agent.engine import run_audit
from privacy_agent.packdocs import AUDIT_SKILLS, generate
from privacy_agent.packs import DEFAULT_PACKS, available_packs, pack_path
from privacy_agent.report import split_report, to_markdown, validate_report


class PackFolderTests(unittest.TestCase):
    def test_one_folder_per_jurisdiction(self):
        self.assertEqual(sorted(available_packs()), sorted(DEFAULT_PACKS))
        for pid in DEFAULT_PACKS:
            self.assertTrue(os.path.isfile(pack_path(pid)))
            self.assertTrue(os.path.isfile(os.path.join(os.path.dirname(pack_path(pid)), "README.md")))

    def test_generated_review_docs_are_up_to_date(self):
        for path, text in generate(os.path.join(ROOT, "docs")).items():
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text, f"{path} is stale: run `privacy-agent packs docs`")

    def test_review_doc_content(self):
        with open(os.path.join(os.path.dirname(pack_path("eu")), "README.md"), encoding="utf-8") as fh:
            t = fh.read()
        self.assertIn("## Reviewer checklist", t)
        self.assertIn("--packs eu", t)
        self.assertIn("**unverified**", t)


class SplitReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_audit(SAMPLE, sample_scope(), now="2026-12-11T00:00:00+00:00")

    def test_split_matches_combined_findings(self):
        for p in self.r["packs"]:
            sub = split_report(self.r, p["pack_id"])
            self.assertEqual(validate_report(sub), [])
            self.assertEqual([x["pack_id"] for x in sub["packs"]], [p["pack_id"]])
            self.assertEqual(sub["packs"][0]["findings"], p["findings"])     # same scan, same findings
            for t in sub["comparison"]:
                self.assertEqual([c["pack_id"] for c in t["cells"]], [p["pack_id"]])
                for c in t["classifications"]:
                    self.assertEqual(c["packs"], [p["pack_id"]])
                    self.assertIn(c["classification"], ("Jurisdiction-specific requirement", "Insufficient evidence"))

    def test_split_keeps_pack_specific_gaps(self):
        cn = split_report(self.r, "china")
        xb = next(t for t in cn["comparison"] if t["topic"] == "cross_border")
        self.assertIn("Insufficient evidence", {c["classification"] for c in xb["classifications"]})
        ca = split_report(self.r, "us_california")
        xb = next(t for t in ca["comparison"] if t["topic"] == "cross_border")
        self.assertTrue(any(c["control"] == "(no rule implemented)" for c in xb["classifications"]))
        self.assertTrue(all(q["pack"] in ("us_california", "*") for q in ca["unanswered_questions"]))

    def test_split_markdown(self):
        md = to_markdown(split_report(self.r, "saudi_arabia"))
        self.assertTrue(md.startswith("# Saudi Arabia (selected PDPL checks) - privacy engineering report"))
        self.assertIn("Single-jurisdiction view", md)
        self.assertNotIn("European Union (selected GDPR checks) (0.1.0)", md)
        for raw in RAW_VALUES:
            self.assertNotIn(raw, md)

    def test_cli_split_reports(self):
        with tempfile.TemporaryDirectory() as d:
            with redirect_stdout(io.StringIO()):
                code = main(["audit", SAMPLE, "--scope", os.path.join(SAMPLE, "privacy-scope.json"),
                             "--out", d, "--split-reports"])
            self.assertEqual(code, 0)
            for pid in DEFAULT_PACKS:
                with open(os.path.join(d, f"privacy-report.{pid}.json"), encoding="utf-8") as fh:
                    self.assertEqual(validate_report(json.load(fh)), [])
                self.assertTrue(os.path.isfile(os.path.join(d, f"privacy-report.{pid}.md")))

    def test_packs_docs_check(self):
        with redirect_stdout(io.StringIO()) as out:
            code = main(["packs", "docs", "--check", "--docs-dir", os.path.join(ROOT, "docs")])
        self.assertEqual(code, 0, out.getvalue())


class SkillTests(unittest.TestCase):
    def test_one_skill_per_jurisdiction(self):
        names = set()
        for pid, skill in AUDIT_SKILLS.items():
            with open(os.path.join(ROOT, "skills", skill, "SKILL.md"), encoding="utf-8") as fh:
                t = fh.read()
            m = re.match(r"---\nname: ([a-z-]+)\ndescription: .+\n---\n", t)
            self.assertIsNotNone(m, skill)
            self.assertEqual(m.group(1), skill)
            self.assertIn(f"--packs {pid}", t)
            names.add(skill)
        self.assertEqual(set(AUDIT_SKILLS), set(DEFAULT_PACKS))
        self.assertNotIn("pdpl-audit", names)   # would collide with the upstream skill when both are installed
        self.assertIn("unverified", open(os.path.join(ROOT, "skills", "eu-audit", "SKILL.md"), encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main()
