"""P0 #4: every implemented rule has a positive (issue), negative (pass / not applicable) and
insufficient-evidence (needs evidence / not evaluated) case on synthetic fixtures."""
import copy
import os
import tempfile
import unittest

from helpers import write_tree

from privacy_agent.engine import run_audit
from privacy_agent.packs import load_packs
from privacy_agent.scope import template

BASE_APP = '''import logging
import chromadb
from openai import OpenAI
logger = logging.getLogger("x")
client = OpenAI()
store = chromadb.PersistentClient(path="d")
collection = store.get_or_create_collection("c")


def index(doc_id, customer_email, text):
    collection.add(ids=[doc_id], documents=[text], metadatas=[{"e": customer_email}])


def ask(question, user_email):
    logger.info("q %s", {LOGARG})
    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": f"{user_email}: {question}"}])
{EXTRA}'''
GOOD_EXTRA = '''

def forget(user_id):
    collection.delete(where={"user_id": user_id})


def purge(cutoff):
    collection.delete(where={"created_at": {"$lt": cutoff}})
'''
DOC_TYPES = ["provider_agreement", "transfer_mechanism", "privacy_notice", "retention_schedule",
             "provider_retention_terms", "deletion_procedure", "pia"]


def scope(doc_status, role, countries, facts=True):
    s = template()
    s["markets"] = {
        "eu": {"established_in_eu": True, "offers_to_or_monitors_individuals_in_eu": True},
        "us_california": {"does_business_in_california": True, "meets_ccpa_business_definition": True},
        "china": {"processes_in_mainland_china": True, "offers_to_or_analyses_individuals_in_china": True},
        "saudi_arabia": {"processes_in_kingdom": True, "processes_residents_data": True},
    }
    if facts:
        s["facts"]["china"] = {"cross_border_pathway": "standard_contract", "ciio_or_volume_threshold": False}
        s["sector"] = "general"          # fully declared scenarios state the sector; "unknown" leaves it null
    s["processing_activities"][0].update(role="controller", data_categories=["contact details"], data_subjects=["users"])
    s["providers"] = [{"name": "OpenAI", "role": role, "processing_countries": countries,
                       "receives_data_categories": ["contact details"]}]
    s["deployment"] = {"hosting_countries": ["US"], "remote_access_from_countries": []}
    if doc_status:
        attrs = {"discloses_retention": doc_status == "present", "discloses_cross_border_transfer": doc_status == "present",
                 "notifies_providers": doc_status == "present"}
        s["documents"] = [{"id": t, "type": t, "status": doc_status, "attributes": attrs} for t in DOC_TYPES]
        s["documents"] += [{"id": f"consent-{c}", "type": "separate_consent_record", "status": doc_status,
                            "attributes": {"context": c}} for c in ("cross_border", "provider_disclosure")]
    return s


SCENARIOS = {
    # positive cases: issues present, documents declared absent
    "bad_processor": (BASE_APP.replace("{LOGARG}", "user_email").replace("{EXTRA}", ""), scope("absent", "processor", ["US"])),
    "bad_independent": (BASE_APP.replace("{LOGARG}", "user_email").replace("{EXTRA}", ""), scope("absent", "independent", ["US"])),
    # negative cases: safe code, documents declared present
    "good_processor": (BASE_APP.replace("{LOGARG}", "redact(user_email)").replace("{EXTRA}", GOOD_EXTRA), scope("present", "processor", ["US"])),
    "good_independent": (BASE_APP.replace("{LOGARG}", "redact(user_email)").replace("{EXTRA}", GOOD_EXTRA), scope("present", "independent", ["US"])),
    # insufficient evidence: nothing declared, roles and locations unknown
    "unknown": (BASE_APP.replace("{LOGARG}", "user_email").replace("{EXTRA}", ""), scope(None, "unknown", None, facts=False)),
    # no analysable code at all
    "no_code": ("", scope(None, "unknown", None, facts=False)),
}
POSITIVE = {"Potential issue"}
NEGATIVE = {"Check passed", "Not applicable"}
INSUFFICIENT = {"Needs evidence", "Not evaluated"}


class RuleMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.outcomes = {}
        for name, (code, sc) in SCENARIOS.items():
            with tempfile.TemporaryDirectory() as d:
                write_tree(d, {"app.py": code} if code else {"README.txt": "no code"})
                r = run_audit(d, copy.deepcopy(sc), now="2026-12-11T00:00:00+00:00")
            for p in r["packs"]:
                for f in p["findings"]:
                    cls.outcomes.setdefault(f["rule_id"], {}).setdefault(name, set()).add(f["outcome"])

    def test_every_implemented_rule_has_three_kinds_of_case(self):
        for pack in load_packs():
            for rule in pack["rules"]:
                if not rule["implemented"]:
                    continue
                seen = set().union(*self.outcomes[rule["rule_id"]].values())
                with self.subTest(rule=rule["rule_id"]):
                    self.assertTrue(seen & POSITIVE, f"{rule['rule_id']} never produced a positive case: {seen}")
                    self.assertTrue(seen & NEGATIVE, f"{rule['rule_id']} never produced a negative case: {seen}")
                    self.assertTrue(seen & INSUFFICIENT, f"{rule['rule_id']} never produced an insufficient case: {seen}")

    def test_good_scenarios_raise_no_issues(self):
        for name in ("good_processor", "good_independent"):
            for rid, by in self.outcomes.items():
                self.assertNotIn("Potential issue", by.get(name, set()), (name, rid))

    def test_unknown_scenario_raises_no_document_based_issue(self):
        for rid, by in self.outcomes.items():
            if "MIN" in rid or "DEL" in rid:   # code-based checks may still flag
                continue
            self.assertNotIn("Potential issue", by.get("unknown", set()), rid)


if __name__ == "__main__":
    unittest.main()
