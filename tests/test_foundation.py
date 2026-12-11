"""P0: schema, scope engine, pack validation."""
import copy
import json
import os
import tempfile
import unittest

from helpers import sample_scope

from privacy_agent import models
from privacy_agent.models import Evidence, Finding
from privacy_agent.packs import DEFAULT_PACKS, PackError, load_pack, load_packs, pack_path, validate_pack
from privacy_agent.scope import (ScopeError, eval_condition, load_scope, pack_applicability, save_scope,
                                 template, unanswered_questions, validate_scope)


def _finding(**kw):
    base = dict(finding_id="F-1", rule_id="R", pack_id="eu", rule_version="0.1.0", topic="cross_border",
                control="c", category="legal_requirement", title="t", subject="s", applicability="applies",
                applicability_rationale="r", outcome="Check passed", severity="info", confidence="low",
                human_review_required=False, rationale="r")
    base.update(kw)
    return Finding(**base)


class SchemaTests(unittest.TestCase):
    def test_outcomes_are_the_five_documented(self):
        self.assertEqual(models.OUTCOMES, ("Check passed", "Potential issue", "Needs evidence", "Not applicable", "Not evaluated"))

    def test_unknown_applicability_cannot_be_not_applicable(self):
        with self.assertRaises(ValueError):
            _finding(applicability="unknown", outcome="Not applicable")

    def test_invalid_values_rejected(self):
        for kw in ({"outcome": "Pass"}, {"severity": "urgent"}, {"confidence": "sure"}, {"applicability": "maybe"}):
            with self.assertRaises(ValueError):
                _finding(**kw)
        with self.assertRaises(ValueError):
            Evidence(kind="x", origin="guess", basis="observed", confidence="low", summary="s")
        with self.assertRaises(ValueError):
            Evidence(kind="x", origin="static_scan", basis="assumed", confidence="low", summary="s")

    def test_evidence_ids_are_stable(self):
        a = Evidence(kind="k", origin="static_scan", basis="observed", confidence="low", summary="s", location={"path": "a.py", "line": 3})
        b = Evidence(kind="k", origin="static_scan", basis="observed", confidence="low", summary="s", location={"path": "a.py", "line": 3})
        self.assertEqual(a.evidence_id, b.evidence_id)


class ScopeTests(unittest.TestCase):
    def test_template_is_valid_and_roundtrips(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            save_scope(template(), p)
            self.assertEqual(load_scope(p), template())

    def test_sample_scope_valid(self):
        self.assertEqual(validate_scope(sample_scope()), [])

    def test_invalid_scope_rejected(self):
        s = template()
        s["markets"]["eu"]["established_in_eu"] = "yes"
        s["providers"] = [{"name": "X", "role": "boss", "processing_countries": ["USA"]}]
        errs = validate_scope(s)
        self.assertTrue(any("true, false or null" in e for e in errs))
        self.assertTrue(any("providers[0].role" in e for e in errs))
        self.assertTrue(any("alpha-2" in e for e in errs))

    def test_bad_json_error_does_not_echo_content(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            with open(p, "w") as fh:
                fh.write('{"email": "someone.real@corp.invalid", oops}')
            with self.assertRaises(ScopeError) as cm:
                load_scope(p)
            self.assertNotIn("someone.real", str(cm.exception))

    def test_kleene_logic(self):
        s = {"a": True, "b": False, "c": None}
        m = []
        self.assertTrue(eval_condition({"any": [{"fact": "a", "equals": True}, {"fact": "c", "equals": True}]}, s, m))
        self.assertIsNone(eval_condition({"any": [{"fact": "b", "equals": True}, {"fact": "c", "equals": True}]}, s, m))
        self.assertFalse(eval_condition({"all": [{"fact": "b", "equals": True}, {"fact": "c", "equals": True}]}, s, m))
        self.assertIn("c", m)

    def test_unknown_applicability_produces_questions_not_na(self):
        packs = load_packs()
        s = template()
        for p in packs:
            app, _, missing = pack_applicability(p, s)
            self.assertEqual(app, "unknown")
            self.assertTrue(missing)
        facts = {q["fact"] for q in unanswered_questions(packs, s)}
        self.assertIn("markets.eu.established_in_eu", facts)
        self.assertIn("markets.us_california.meets_ccpa_business_definition", facts)

    def test_declared_false_is_does_not_apply(self):
        eu = load_packs(["eu"])[0]
        s = template()
        s["markets"]["eu"] = {"established_in_eu": False, "offers_to_or_monitors_individuals_in_eu": False}
        self.assertEqual(pack_applicability(eu, s)[0], "does_not_apply")


class PackTests(unittest.TestCase):
    def test_all_packs_valid(self):
        packs = load_packs()
        self.assertEqual([p["pack_id"] for p in packs], list(DEFAULT_PACKS))
        for p in packs:
            impl = [r for r in p["rules"] if r["implemented"]]
            self.assertGreaterEqual(len(impl), 5, p["pack_id"])
            for r in impl:
                self.assertTrue(r["source_refs"])
                self.assertIn(r["topic"], ("external_disclosure", "retention_deletion", "cross_border"))

    def test_review_status_derivation(self):
        packs = {p["pack_id"]: p for p in load_packs()}
        for r in packs["eu"]["rules"]:
            if r["implemented"]:
                self.assertEqual(r["review_status"], "unverified")
                self.assertIsNone(r["verified_on"])
        for pid in ("us_california", "china"):
            for r in packs[pid]["rules"]:
                self.assertEqual(r["review_status"], "provision_text_checked")
                self.assertEqual(r["verified_on"], "2026-12-11")
        # a rule citing an unverified source is unverified even if other sources are checked
        xb = next(r for r in packs["saudi_arabia"]["rules"] if r["rule_id"] == "SA-PDPL-XB-01")
        self.assertEqual(xb["review_status"], "unverified")
        self.assertEqual(next(r for r in packs["china"]["rules"] if r["rule_id"] == "CN-PIPL-XB-01")["effective_dates"], ["2021-11-01"])

    def _pack(self):
        with open(pack_path("eu"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_validator_catches_errors(self):
        cases = []
        p = self._pack(); p["rules"][0]["source_refs"] = []; cases.append((p, "at least one source"))
        p = self._pack(); p["rules"][0]["evaluator"] = "magic"; cases.append((p, "known evaluator"))
        p = self._pack(); p["sources"][0]["reviewed_on"] = "2026-01-01"; cases.append((p, "must not carry reviewed_on"))
        p = self._pack(); p["sources"][0]["review_status"] = "provision_text_checked"; cases.append((p, "need reviewed_on"))
        p = self._pack(); p["rules"].append(copy.deepcopy(p["rules"][0])); cases.append((p, "duplicate rule_id"))
        p = self._pack(); p["rules"][-1]["evaluator"] = "provider_agreement"; cases.append((p, "placeholder rule"))
        p = self._pack(); p["pack_version"] = "1"; cases.append((p, "MAJOR.MINOR.PATCH"))
        p = self._pack(); p["rules"][0]["source_refs"][0]["source"] = "nope"; cases.append((p, "unknown source"))
        p = self._pack(); p["schema_version"] = "9"; cases.append((p, "schema_version"))
        for pack, msg in cases:
            errs = validate_pack(pack)
            self.assertTrue(any(msg in e for e in errs), (msg, errs))

    def test_invalid_pack_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json")
            with open(p, "w") as fh:
                fh.write("{}")
            with self.assertRaises(PackError):
                load_pack(p)
        with self.assertRaises(PackError):
            load_packs(["../etc"])


if __name__ == "__main__":
    unittest.main()
