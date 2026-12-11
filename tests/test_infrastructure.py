"""P2: Terraform/AWS declared-infrastructure checks."""
import os
import tempfile
import unittest

from helpers import SAMPLE, findings, sample_scope, write_tree

from privacy_agent.engine import run_audit
from privacy_agent.packs import load_regions
from privacy_agent.report import validate_report
from privacy_agent.scanners.terraform import TerraformScanner

NOW = "2026-12-11T00:00:00+00:00"


def tf(src):
    s = TerraformScanner()
    s.add_file("main.tf", src)
    return s.finish(), s


class RegionMapTests(unittest.TestCase):
    def test_reviewed_geography(self):
        regions = load_regions()["aws"]["regions"]
        self.assertEqual(regions["me-central-1"]["country"], "AE")   # UAE, not Saudi Arabia
        self.assertEqual(regions["me-south-1"]["country"], "BH")
        self.assertEqual(regions["sa-east-1"]["country"], "BR")      # South America, not Saudi Arabia
        self.assertEqual(regions["eu-west-2"]["country"], "GB")      # not EU
        self.assertEqual(regions["eu-central-2"]["country"], "CH")   # not EU
        self.assertFalse(any(r["country"] == "SA" for r in regions.values()))
        self.assertFalse(regions["cn-north-1"]["verified"])


class ParserTests(unittest.TestCase):
    def test_region_from_variable_default_and_comments(self):
        ev, _ = tf('variable "r" {\n default = "me-central-1"\n}\n# provider "aws" { region = "us-east-1" }\n'
                   'provider "aws" {\n  region = var.r // inline comment\n}\n')
        regs = [e for e in ev if e.kind == "iac_region"]
        self.assertEqual(len(regs), 1)
        self.assertEqual((regs[0].attributes["region"], regs[0].attributes["country"]), ("me-central-1", "AE"))
        self.assertEqual(regs[0].attributes["state"], "declared_iac")
        self.assertEqual(regs[0].basis, "declared")

    def test_unresolvable_region_is_unknown(self):
        ev, _ = tf('provider "aws" {\n  region = local.region\n}\n')
        self.assertIsNone(ev[0].attributes["country"])
        self.assertEqual(ev[0].confidence, "low")

    def test_bucket_controls_and_log_retention(self):
        ev, _ = tf('provider "aws" {\n region = "us-east-1"\n}\n'
                   'resource "aws_s3_bucket" "b" {\n bucket = "x"\n}\n'
                   'resource "aws_cloudwatch_log_group" "g" {\n name = "g"\n retention_in_days = 30\n}\n'
                   'resource "aws_db_instance" "d" {\n publicly_accessible = true\n}\n')
        ctl = [e for e in ev if e.kind == "iac_bucket_controls"][0].attributes
        self.assertEqual((ctl["public_block"], ctl["encryption"], ctl["expiration_days"]), (None, None, None))
        ret = [e for e in ev if e.kind == "retention_setting"][0]
        self.assertEqual((ret.attributes["target"], ret.attributes["value"]), ("cloud_logs", 30))
        db = [e for e in ev if e.kind == "iac_store" and e.attributes["resource_type"] == "aws_db_instance"][0]
        self.assertIs(db.attributes["publicly_accessible"], True)

    def test_malformed_file_reported(self):
        _, s = tf('resource "aws_s3_bucket" "b" {\n bucket = "x"\n')
        self.assertEqual(s.parse_errors, ["main.tf"])


class EngineIntegrationTests(unittest.TestCase):
    def test_sample_iac_results(self):
        r = run_audit(SAMPLE, sample_scope(), now=NOW)
        self.assertEqual(validate_report(r), [])
        obs = [o["observation"] for o in r["infrastructure_observations"]]
        self.assertTrue(any("no retention set" in o for o in obs))
        self.assertTrue(any("no server-side encryption" in o for o in obs))
        self.assertFalse(any("public access" in o for o in obs))   # block declared in fixture
        ret = [f for f in findings(r, rule_id="EU-GDPR-RET-01") if "ticket_exports" in f["subject"]][0]
        self.assertEqual(ret["outcome"], "Check passed")
        self.assertTrue(any("not verified deployed state" in a for a in ret["assumptions"]))
        for o in r["infrastructure_observations"]:
            self.assertEqual(o["category"], "engineering_recommendation")

    def test_uae_region_is_outside_saudi_perimeter(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"main.tf": 'provider "aws" {\n region = "me-central-1"\n}\n'
                                      'resource "aws_s3_bucket" "exports" {\n bucket = "x"\n}\n'})
            s = sample_scope()
            s["providers"], s["documents"] = [], []
            s["deployment"]["hosting_countries"] = None
            s["data_stores"] = [{"name": "exports", "match": "exports", "contains_data_categories": ["contact details"]}]
            r = run_audit(d, s, now=NOW)
            f = [x for x in findings(r, rule_id="SA-PDPL-XB-01") if "exports" in x["subject"]][0]
            self.assertEqual(f["outcome"], "Needs evidence")
            self.assertIn("(AE)", f["rationale"])
            node = [n for n in r["flows"]["nodes"] if n["id"].startswith("iac:")][0]
            self.assertEqual((node["countries"], node["location_basis"]), (["AE"], "declared_iac"))

    def test_tfstate_never_opened(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"terraform.tfstate": '{"secret": "SENTINEL_STATE_VALUE"}', "main.tf": ""})
            r = run_audit(d, sample_scope(), now=NOW)
            self.assertIn("terraform.tfstate", r["target"]["walk"]["skipped_sensitive_files_not_opened"])
            import json
            self.assertNotIn("SENTINEL_STATE_VALUE", json.dumps(r))


if __name__ == "__main__":
    unittest.main()
