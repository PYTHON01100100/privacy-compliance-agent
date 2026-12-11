"""Saudi sector modules (SAMA / health / government) as scoped placeholders, sector-aware transfer
questions, rule-level applicability, and the restored sensitive-column dictionary."""
import copy
import json
import unittest

from helpers import SAMPLE, findings, sample_scope

from privacy_agent.engine import run_audit
from privacy_agent.packs import load_pack, pack_path, validate_pack
from privacy_agent.report import validate_report
from privacy_agent.scanners.pii import header_hits
from privacy_agent.scope import eval_condition, sector_list, template, unanswered_questions, validate_scope

NOW = "2026-12-11T00:00:00+00:00"
SECTOR_RULES = {"SA-SAMA-00": "financial", "SA-HEALTH-00": "health", "SA-GOV-00": "government"}


def audit(sector, **changes):
    s = sample_scope()
    s["sector"] = sector
    for k, v in changes.items():
        s[k] = v
    return run_audit(SAMPLE, s, now=NOW)


class SectorScopeTests(unittest.TestCase):
    def test_aliases_and_validation(self):
        self.assertEqual(sector_list("SAMA"), ["financial"])
        self.assertEqual(sector_list(["gov", "health"]), ["government", "health"])
        self.assertIsNone(sector_list(None))
        s = template()
        for ok in ("general", "fintech", ["sama", "gov", "health"], None):
            s["sector"] = ok
            self.assertEqual(validate_scope(s), [], ok)
        s["sector"] = "crypto"
        self.assertTrue(any("sector values" in e for e in validate_scope(s)))
        s["sector"] = 3
        self.assertTrue(any("sector must be" in e for e in validate_scope(s)))

    def test_contains_condition_is_three_valued(self):
        cond = {"fact": "sector", "contains": "financial"}
        self.assertTrue(eval_condition(cond, {"sector": ["sama"]}, []))
        self.assertFalse(eval_condition(cond, {"sector": "general"}, []))
        missing = []
        self.assertIsNone(eval_condition(cond, {"sector": None}, missing))
        self.assertEqual(missing, ["sector"])

    def test_unknown_sector_becomes_a_question(self):
        s = template()
        s["sector"] = None
        self.assertIn("sector", {q["fact"] for q in unanswered_questions([], s)})


class SectorPlaceholderTests(unittest.TestCase):
    def test_declared_sector_selects_its_module(self):
        r = audit("sama")
        self.assertEqual(validate_report(r), [])
        for rid, sector in SECTOR_RULES.items():
            f = findings(r, rule_id=rid)[0]
            if sector == "financial":
                self.assertEqual((f["outcome"], f["applicability"]), ("Not evaluated", "applies"))
                self.assertIn("references/sectors/sama.md", f["rationale"])
                self.assertIn("Unsupported placeholder - not an implemented check", f["limitations"])
            else:
                self.assertEqual((f["outcome"], f["applicability"]), ("Not applicable", "does_not_apply"))

    def test_unknown_sector_is_never_not_applicable(self):
        r = audit(None)
        for rid in SECTOR_RULES:
            f = findings(r, rule_id=rid)[0]
            self.assertEqual((f["outcome"], f["applicability"]), ("Not evaluated", "unknown"))
            self.assertTrue(any("sector" in m.lower() for m in f["missing_evidence"]))

    def test_pack_out_of_scope_wins(self):
        s_markets = copy.deepcopy(sample_scope()["markets"])
        s_markets["saudi_arabia"] = {"processes_in_kingdom": False, "processes_residents_data": False}
        r = audit("health", markets=s_markets)
        self.assertEqual(findings(r, rule_id="SA-HEALTH-00")[0]["outcome"], "Not applicable")

    def test_placeholders_counted_as_unsupported_not_concluded(self):
        r = audit(["sama", "health"])
        cov = next(c for c in r["coverage"]["packs"] if c["pack_id"] == "saudi_arabia")
        self.assertTrue(set(SECTOR_RULES) <= set(cov["placeholders_unsupported"]))
        self.assertFalse(set(SECTOR_RULES) & set(cov["rules_concluded"]))
        self.assertNotIn("other", {t["topic"] for t in r["comparison"]})


class SectorTransferTests(unittest.TestCase):
    def _xb(self, r, subject="OpenAI"):
        return [f for f in findings(r, rule_id="SA-PDPL-XB-01") if f["subject"] == subject][0]

    def test_sector_questions_added_only_for_declared_sector(self):
        fin = self._xb(audit("financial"))
        self.assertTrue(any("SAMA" in m and "not verified" in m for m in fin["missing_evidence"]))
        self.assertFalse(any("MOH" in m for m in fin["missing_evidence"]))
        gen = self._xb(audit("general"))
        self.assertFalse(any("sector" in m.lower() for m in gen["missing_evidence"]))
        unk = self._xb(audit(None))
        self.assertTrue(any(m.startswith("Sector not declared") for m in unk["missing_evidence"]))
        # other packs are not affected by Saudi sector notes
        eu = [f for f in findings(audit("financial"), rule_id="EU-GDPR-XB-01") if f["subject"] == "OpenAI"][0]
        self.assertFalse(any("SAMA" in m for m in eu["missing_evidence"]))

    def test_sector_question_blocks_a_document_based_pass(self):
        docs = sample_scope()["documents"] + [{"id": "sa-xb", "type": "transfer_mechanism", "status": "present",
                                                "applies_to_providers": ["OpenAI"], "jurisdictions": ["saudi_arabia"]}]
        markets = copy.deepcopy(sample_scope()["markets"])
        markets["saudi_arabia"]["processes_in_kingdom"] = True   # no direct-collection interpretation question
        self.assertEqual(self._xb(audit("general", documents=docs, markets=markets))["outcome"], "Check passed")
        self.assertEqual(self._xb(audit("health", documents=docs, markets=markets))["outcome"], "Needs evidence")


class PackFieldValidationTests(unittest.TestCase):
    def _sa(self):
        with open(pack_path("saudi_arabia"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_sector_rules_present(self):
        p = load_pack(pack_path("saudi_arabia"))
        rules = {r["rule_id"]: r for r in p["rules"]}
        for rid in SECTOR_RULES:
            self.assertFalse(rules[rid]["implemented"])
            self.assertEqual(rules[rid]["category"], "sector_control")
            self.assertIn("not verified", rules[rid]["requirement"])

    def test_invalid_reference_and_applicability_rejected(self):
        p = self._sa()
        rule = next(r for r in p["rules"] if r["rule_id"] == "SA-SAMA-00")
        rule["reference"] = "references/sectors/nope.md"
        self.assertTrue(any("not listed in reference_material" in e for e in validate_pack(p)))
        p = self._sa()
        rule = next(r for r in p["rules"] if r["rule_id"] == "SA-GOV-00")
        rule["applicability"] = {"condition": "sector"}
        self.assertTrue(any("applicability needs" in e for e in validate_pack(p)))
        p = self._sa()
        p["rules"][0]["reference"] = "references/pdpl-law.md"
        self.assertTrue(any("implemented rules cite sources" in e for e in validate_pack(p)))


class HeaderKeywordTests(unittest.TestCase):
    def test_token_matching_avoids_substring_false_positives(self):
        self.assertEqual(header_hits("section,ticket_id,download,trace_id"), {})
        self.assertEqual(header_hits("تحميل"), {})            # "download" contains the word for pregnancy
        self.assertEqual(header_hits("religion,Sect")["religion_belief_politics"], ["religion", "sect"])

    def test_formats_and_stems(self):
        self.assertEqual(header_hits("patientBloodType;Diagnosis_Code")["health"], ["blood_type", "diagnos"])
        self.assertEqual(header_hits("iqama-number")["identity_document"], ["iqama"])
        self.assertEqual(header_hits("credit score")["credit"], ["credit_score"])
        self.assertIn("health", header_hits("الحمل"))             # Arabic article + keyword
        self.assertIn("parentage_unknown", header_hits("unknown_parent_flag"))           # restored upstream category


if __name__ == "__main__":
    unittest.main()
