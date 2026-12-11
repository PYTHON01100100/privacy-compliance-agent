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
from privacy_agent.skills_install import SKILLS_DIR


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
            with open(os.path.join(SKILLS_DIR, skill, "SKILL.md"), encoding="utf-8") as fh:
                t = fh.read()
            m = re.match(r"---\nname: ([a-z-]+)\ndescription: .+\n---\n", t)
            self.assertIsNotNone(m, skill)
            self.assertEqual(m.group(1), skill)
            self.assertIn(f"--packs {pid}", t)
            names.add(skill)
        self.assertEqual(set(AUDIT_SKILLS), set(DEFAULT_PACKS))
        self.assertNotIn("pdpl-audit", names)   # would collide with the upstream skill when both are installed
        with open(os.path.join(SKILLS_DIR, "eu-audit", "SKILL.md"), encoding="utf-8") as fh:
            self.assertIn("unverified", fh.read())


if __name__ == "__main__":
    unittest.main()


class SaudiReferenceMaterialTests(unittest.TestCase):
    SA = os.path.dirname(pack_path("saudi_arabia"))

    def test_listed_and_unverified(self):
        from privacy_agent.packs import load_pack
        pack = load_pack(pack_path("saudi_arabia"))
        paths = {m["path"] for m in pack["reference_material"]}
        self.assertIn("references/sectors/sama.md", paths)
        self.assertEqual(len(paths), 10)
        for m in pack["reference_material"]:
            self.assertEqual(m["review_status"], "unverified")
            self.assertIs(m["used_as_rule_source"], False)
        refs = {r["source"] for rule in pack["rules"] for r in rule["source_refs"]}
        self.assertEqual(refs, {"pdpl", "sa-transfer-reg"})   # rules never cite upstream summaries

    def test_copies_are_verbatim_when_upstream_present(self):
        up = os.path.join(ROOT, "ref", "PDPL-main", "pdpl-audit", "references")
        if not os.path.isdir(up):
            self.skipTest("upstream reference checkout not present")
        for dp, _, fns in os.walk(up):
            for fn in fns:
                src = os.path.join(dp, fn)
                dst = os.path.join(self.SA, "references", os.path.relpath(src, up))
                # compare content with line endings normalised (git may check out CRLF on Windows)
                with open(src, "rb") as a, open(dst, "rb") as b:
                    self.assertEqual(a.read().replace(b"\r\n", b"\n"), b.read().replace(b"\r\n", b"\n"), dst)

    def test_license_notice_kept(self):
        with open(os.path.join(self.SA, "references", "README.md"), encoding="utf-8") as fh:
            t = fh.read()
        self.assertIn("Copyright (c) 2026 pdpl-audit contributors", t)
        self.assertIn("not rule sources", t)

    def test_validator_rejects_misuse(self):
        import copy as _copy
        from privacy_agent.packs import PackError, load_pack, validate_pack
        with open(pack_path("saudi_arabia"), encoding="utf-8") as fh:
            base = json.load(fh)
        p = _copy.deepcopy(base); p["reference_material"][0]["used_as_rule_source"] = True
        self.assertTrue(any("used_as_rule_source" in e for e in validate_pack(p)))
        p = _copy.deepcopy(base); p["reference_material"][0]["path"] = "../../eu/pack.json"
        self.assertTrue(any("inside the pack folder" in e for e in validate_pack(p)))
        with tempfile.TemporaryDirectory() as d:
            p = _copy.deepcopy(base); p["reference_material"][0]["path"] = "references/missing.md"
            path = os.path.join(d, "pack.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(p, fh)
            with self.assertRaises(PackError):
                load_pack(path)
