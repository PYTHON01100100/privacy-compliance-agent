"""P1: four-pack evaluation, traceability, comparison, reports and CLI."""
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from helpers import RAW_VALUES, SAFE, SAMPLE, findings, safe_scope, sample_scope, write_tree

from privacy_agent.cli import main
from privacy_agent.engine import run_audit
from privacy_agent.report import to_json, to_markdown, validate_report

NOW = "2026-12-11T00:00:00+00:00"


class SampleAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_audit(SAMPLE, sample_scope(), now=NOW)

    def test_report_validates(self):
        self.assertEqual(validate_report(self.r), [])
        self.assertEqual([p["pack_id"] for p in self.r["packs"]], ["eu", "us_california", "china", "saudi_arabia"])

    def test_known_issue_log_pii_across_packs(self):
        for rid in ("EU-GDPR-MIN-01", "CN-PIPL-MIN-01", "SA-PDPL-MIN-01"):
            f = findings(self.r, rule_id=rid)[0]
            self.assertEqual(f["outcome"], "Potential issue", rid)
            self.assertTrue(f["human_review_required"])
        ca = findings(self.r, rule_id="CA-CCPA-MIN-01")[0]
        self.assertEqual((ca["outcome"], ca["outcome_if_applicable"], ca["applicability"]),
                         ("Needs evidence", "Potential issue", "unknown"))

    def test_findings_trace_to_fixture_evidence(self):
        ev = {e["evidence_id"]: e for e in self.r["evidence"]}
        f = findings(self.r, rule_id="EU-GDPR-MIN-01")[0]
        locs = {(ev[x]["location"].get("path"), ev[x]["location"].get("line")) for x in f["evidence_ids"]}
        self.assertEqual(locs, {("app.py", 30)})
        with open(os.path.join(SAMPLE, "app.py"), encoding="utf-8") as fh:
            self.assertIn("logger.info", fh.read().splitlines()[29])
        for p in self.r["packs"]:
            for f in p["findings"]:
                for x in f["evidence_ids"]:
                    self.assertIn(x, ev)

    def test_missing_evidence_stays_needs_evidence(self):
        f = [x for x in findings(self.r, rule_id="EU-GDPR-RET-01") if x["subject"] == "OpenAI"][0]
        self.assertEqual(f["outcome"], "Needs evidence")
        self.assertTrue(f["missing_evidence"])
        self.assertTrue(any("does not establish" in a for a in f["assumptions"]))  # store=False is not ZDR

    def test_declared_document_pass_requires_review(self):
        f = findings(self.r, rule_id="EU-GDPR-PROC-01")[0]
        self.assertEqual(f["outcome"], "Check passed")
        self.assertTrue(f["human_review_required"])
        self.assertTrue(any("not reviewed" in a for a in f["assumptions"]))

    def test_unverified_rules_carry_limitations(self):
        for f in findings(self.r, "eu"):
            if f["rule_review_status"] == "unverified":
                self.assertTrue(any("not a legal conclusion" in l for l in f["limitations"]))

    def test_china_role_and_direct_collection_interpretation(self):
        prv = findings(self.r, rule_id="CN-PIPL-PRV-01")[0]
        self.assertEqual((prv["outcome"], prv["applicability"]), ("Not applicable", "does_not_apply"))
        xb = [x for x in findings(self.r, rule_id="CN-PIPL-XB-01") if x["subject"] == "OpenAI"][0]
        self.assertEqual(xb["outcome"], "Needs evidence")
        self.assertTrue(any("Legal interpretation" in m for m in xb["missing_evidence"]))
        self.assertTrue(any("thresholds are not evaluated" in m for m in xb["missing_evidence"]))

    def test_comparison_classes(self):
        topics = {t["topic"]: t for t in self.r["comparison"]}
        xb = {(c["classification"], c["control"]) for c in topics["cross_border"]["classifications"]}
        self.assertIn(("Shared requirement", "transfer_mechanism"), xb)
        self.assertIn(("Compatible difference", "transfer_mechanism"), xb)
        self.assertIn(("Jurisdiction-specific requirement", "cross_border_separate_consent"), xb)
        self.assertIn(("Jurisdiction-specific requirement", "(no rule implemented)"), xb)
        self.assertIn(("Insufficient evidence", "*"), xb)
        self.assertNotIn("Potential conflict", {c for c, _ in xb})
        ca = next(c for c in topics["cross_border"]["cells"] if c["pack_id"] == "us_california")
        self.assertEqual(ca["summary"], "No rule implemented")
        for t in topics.values():
            for c in t["classifications"]:
                for k in ("evidence_ids", "assumptions", "missing_inputs", "source_refs"):
                    self.assertIn(k, c)

    def test_no_global_score(self):
        blob = to_json(self.r).lower()
        self.assertNotIn('"score"', blob)
        self.assertIn("no overall compliance score", blob)

    def test_flow_map_marks_uncertainty(self):
        edges = {(e["from"], e["to"]): e for e in self.r["flows"]["edges"]}
        self.assertEqual(edges[("app", "provider:openai")]["path_status"], "observed")
        self.assertEqual(edges[("store:collection", "provider:openai")]["path_status"], "inferred")
        self.assertTrue(any("subprocessors" in g for g in self.r["flows"]["gaps"]))
        self.assertIn("flowchart LR", self.r["flow_mermaid"])

    def test_markdown_sections_and_masking(self):
        md = to_markdown(self.r)
        for h in ("## 1. Scope and applicability", "## 2. Coverage (no overall score)", "## 3. Four-pack comparison",
                  "## 4. Data-flow map", "## 5. Findings by pack", "## 8. Rule versions and sources", "```mermaid"):
            self.assertIn(h, md)
        for raw in RAW_VALUES:
            self.assertNotIn(raw, md)


class SafeAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_audit(SAFE, safe_scope(), now=NOW)

    def test_validates(self):
        self.assertEqual(validate_report(self.r), [])

    def test_safe_patterns_pass(self):
        self.assertEqual({f["outcome"] for f in findings(self.r, rule_id="EU-GDPR-MIN-01")}, {"Check passed"})
        dele = findings(self.r, rule_id="EU-GDPR-DEL-01")
        self.assertEqual([f["outcome"] for f in dele], ["Check passed"])
        ret = [f for f in findings(self.r, rule_id="SA-PDPL-RET-01") if f["subject"].startswith("Vector store")]
        self.assertEqual(ret[0]["outcome"], "Check passed")

    def test_declared_out_of_scope_packs_not_applicable(self):
        for pid in ("us_california", "china"):
            self.assertEqual({f["outcome"] for f in findings(self.r, pid)}, {"Not applicable"})
            self.assertEqual({f["applicability"] for f in findings(self.r, pid)}, {"does_not_apply"})

    def test_saudi_hosted_store_is_inside_perimeter(self):
        xb = [f for f in findings(self.r, rule_id="SA-PDPL-XB-01") if f["subject"].startswith("Vector store")][0]
        self.assertEqual(xb["outcome"], "Not applicable")
        eu = [f for f in findings(self.r, rule_id="EU-GDPR-XB-01") if f["subject"].startswith("Vector store")][0]
        self.assertEqual(eu["outcome"], "Needs evidence")  # SA is outside the EEA, no mechanism declared


class ScopeVariationTests(unittest.TestCase):
    def test_unknown_scope_never_not_applicable(self):
        s = sample_scope()
        for m in s["markets"].values():
            for k in m:
                m[k] = None
        r = run_audit(SAMPLE, s, now=NOW)
        self.assertEqual(validate_report(r), [])
        for f in findings(r):
            if f["outcome"] == "Not applicable":
                # only possible where a declared fact (here: sector "general") rules the rule out
                self.assertEqual(f["applicability"], "does_not_apply")
                self.assertIn(f["rule_id"], ("SA-SAMA-00", "SA-HEALTH-00", "SA-GOV-00"))
                self.assertIn("Rule scope (does_not_apply)", f["applicability_rationale"])
        self.assertGreaterEqual(len(r["unanswered_questions"]), 8)

    def test_provider_location_unknown_needs_evidence(self):
        s = sample_scope()
        s["providers"][0]["processing_countries"] = None
        r = run_audit(SAMPLE, s, now=NOW)
        f = [x for x in findings(r, rule_id="EU-GDPR-XB-01") if x["subject"] == "OpenAI"][0]
        self.assertEqual(f["outcome"], "Needs evidence")
        self.assertTrue(any("Processing countries of OpenAI" in m for m in f["missing_evidence"]))

    def test_declared_retention_obligation_yields_potential_conflict(self):
        s = sample_scope()
        s["legal_retention_obligations"] = [{"market": "saudi_arabia", "store": "collection", "minimum": "5 years",
                                             "basis": "synthetic test declaration"}]
        r = run_audit(SAMPLE, s, now=NOW)
        rd = next(t for t in r["comparison"] if t["topic"] == "retention_deletion")
        conf = [c for c in rd["classifications"] if c["classification"] == "Potential conflict"]
        self.assertEqual(len(conf), 1)
        self.assertIn("not a confirmed conflict", conf[0]["explanation"])

    def test_dependency_only_project(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"requirements.txt": "anthropic\n", "main.py": "print('hello')\n"})
            r = run_audit(d, sample_scope() | {"providers": [], "documents": []}, now=NOW)
            f = findings(r, rule_id="EU-GDPR-PROC-01")[0]
            self.assertEqual(f["outcome"], "Needs evidence")
            self.assertIn("dependency", f["subject"])


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_audit_writes_both_formats(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = self.run_cli("audit", SAMPLE, "--scope", os.path.join(SAMPLE, "privacy-scope.json"), "--out", d)
            self.assertEqual(code, 0)
            with open(os.path.join(d, "privacy-report.json"), encoding="utf-8") as fh:
                rep = json.load(fh)
            self.assertEqual(validate_report(rep), [])
            self.assertTrue(os.path.exists(os.path.join(d, "privacy-report.md")))
            for raw in RAW_VALUES:
                self.assertNotIn(raw, out)

    def test_scope_and_pack_commands(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            self.assertEqual(self.run_cli("scope", "init", "--out", p)[0], 0)
            self.assertEqual(self.run_cli("scope", "init", "--out", p)[0], 2)  # no overwrite
            self.assertEqual(self.run_cli("scope", "validate", p)[0], 0)
            code, out, _ = self.run_cli("scope", "questions", p)
            self.assertIn("markets.china.processes_in_mainland_china", out)
        self.assertEqual(self.run_cli("packs", "validate")[0], 0)
        code, out, _ = self.run_cli("packs", "list")
        self.assertIn("eu", out)
        self.assertIn("unverified", out)

    def test_error_paths_do_not_leak(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as fh:
                fh.write('{"schema_version": "1", "providers": [{"name": "layla.synthetic@example-corp.invalid", "role": "x"}]}')
            code, out, err = self.run_cli("audit", SAMPLE, "--scope", bad, "--out", d)
            self.assertEqual(code, 2)
            self.assertNotIn("layla.synthetic", err + out)
            code, _, err = self.run_cli("audit", os.path.join(d, "missing"), "--scope",
                                        os.path.join(SAMPLE, "privacy-scope.json"), "--out", d)
            self.assertEqual(code, 2)
            self.assertIn("not a directory", err)


if __name__ == "__main__":
    unittest.main()
