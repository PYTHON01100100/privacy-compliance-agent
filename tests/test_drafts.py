"""P3: evidence-linked drafts; example CI configs load."""
import os
import re
import tempfile
import unittest

from helpers import RAW_VALUES, ROOT, SAMPLE, sample_scope, write_tree

from privacy_agent.ci import load_gate, load_suppressions
from privacy_agent.drafts import dsr_plan, inventory, notice_points
from privacy_agent.engine import run_audit

NOW = "2026-12-11T00:00:00+00:00"


class DraftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_audit(SAMPLE, sample_scope(), now=NOW)
        cls.ev_ids = {e["evidence_id"] for e in cls.r["evidence"]}

    def _linked(self, text):
        ids = set(re.findall(r"E-[0-9a-f]{12}", text))
        self.assertTrue(ids)
        self.assertTrue(ids <= self.ev_ids, ids - self.ev_ids)

    def test_inventory_is_tagged_and_linked(self):
        t = inventory(self.r)
        self.assertIn("DRAFT", t)
        self.assertIn("US (DECLARED)", t)
        self.assertIn("(DECLARED (IaC))", t)
        self.assertIn("## OPEN questions", t)
        self.assertNotIn("Chroma (vector store", t)   # observed in code, so not listed as a mere candidate
        self._linked(t)
        for raw in RAW_VALUES:
            self.assertNotIn(raw, t)

    def test_dependency_only_is_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"requirements.txt": "sentry-sdk\n", "app.py": "x = 1\n"})
            s = sample_scope()
            s["providers"], s["documents"], s["data_stores"] = [], [], []
            t = inventory(run_audit(d, s, now=NOW))
            self.assertIn("CANDIDATE integrations", t)
            self.assertIn("Sentry", t)

    def test_notice_points_distinguish_path_and_location(self):
        t = notice_points(self.r)
        self.assertIn("**OpenAI** [path: OBSERVED]; location: US [location: DECLARED]", t)
        self.assertIn("EU-GDPR-NOT-01", t)
        self._linked(t)

    def test_dsr_plan_has_no_endpoint_code_and_lists_prerequisites(self):
        t = dsr_plan(self.r)
        self.assertIn("not** generated endpoint code", t)
        for k in ("Identity verification", "Authorisation", "Backups and replicas", "Retention exceptions"):
            self.assertIn(k, t)
        self.assertIn("none found (OPEN)", t)
        self.assertNotIn("def ", t)
        self.assertNotIn("@app.", t)


class ExampleConfigTests(unittest.TestCase):
    def test_example_ci_configs_are_valid(self):
        g = load_gate(os.path.join(ROOT, "examples", "ci", "privacy-gate.json"))
        self.assertEqual(g["mode"], "report-only")
        sups, warns = load_suppressions(os.path.join(ROOT, "examples", "ci", "privacy-suppressions.json"), "2026-12-11")
        self.assertEqual((len(sups), warns), (1, []))


if __name__ == "__main__":
    unittest.main()
