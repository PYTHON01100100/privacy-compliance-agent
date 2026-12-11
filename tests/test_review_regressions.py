"""Regression cases for verified correctness and output-protection defects."""
import json
import tempfile
import unittest

from helpers import sample_scope, write_tree
from privacy_agent.engine import run_audit
from privacy_agent.flows import build_flows
from privacy_agent.collect import collect
from privacy_agent.patches import PatchError, _rewrite_log_call
from privacy_agent.report import split_report, to_json, to_markdown, validate_report
from privacy_agent.scanners.python_ai import PythonAIScanner
from privacy_agent.scanners.terraform import TerraformScanner


def tf(text):
    scanner = TerraformScanner()
    scanner.add_file("main.tf", text)
    return scanner.finish()


class ReviewRegressionTests(unittest.TestCase):
    def test_r01_public_outputs_mask_scope_and_evidence_attributes(self):
        raw_email, raw_token = "reviewer@example.invalid", "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX"
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"app.py": "import logging\nlogging.basicConfig(filename='reviewer@example.invalid.log')\n"})
            scope = sample_scope()
            scope["product"]["description"] = raw_email + " " + raw_token
            report = run_audit(d, scope, now="2026-12-11T00:00:00+00:00")
            for value in (to_json(report), to_markdown(report), to_json(split_report(report, "eu"))):
                self.assertNotIn(raw_email, value)
                self.assertNotIn(raw_token, value)
                self.assertEqual(validate_report(json.loads(to_json(report))), [])

    def test_r02_mixed_sanitized_and_raw_values_keep_labels(self):
        src = """import logging
def f(email):
    payload = redact(email) + email
    fstring = f'{redact(email)} {email}'
    grouped = [redact(email), email]
    logging.info('%s %s %s', payload, fstring, grouped)
"""
        log = [e for e in PythonAIScanner().scan("m.py", src) if e.kind == "log_sink"][0]
        self.assertIn("personal_data_field:email", log.attributes["data_labels"])
        self.assertFalse(log.attributes["sanitized"])

    def test_r03_known_http_provider_has_provider_flow(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"app.py": "import requests\ndef f(email):\n requests.post('https://api.openai.com/v1/responses', json={'input': email})\n"})
            c = collect(d, sample_scope())
            flows = build_flows(c, sample_scope())
            node = next(n for n in flows["nodes"] if n["id"] == "provider:openai")
            edge = next(e for e in flows["edges"] if e["to"] == node["id"])
            self.assertEqual((edge["kind"], edge["personal_data"]), ("disclosure", "established"))

    def test_r04_regions_produce_distinct_provider_destinations(self):
        src = """import boto3
def eu(email):
 c = boto3.client('bedrock-runtime', region_name='eu-central-1')
 c.converse(messages=[email])
def us(email):
 c = boto3.client('bedrock-runtime', region_name='us-east-1')
 c.converse(messages=[email])
"""
        scanner = PythonAIScanner(); scanner.scan("m.py", src)
        class C:
            evidence = scanner.evidence
            def by_kind(self, *ks): return [e for e in self.evidence if e.kind in ks]
            def get(self, eid): return next((e for e in self.evidence if e.evidence_id == eid), None)
        nodes = [n for n in build_flows(C(), sample_scope())["nodes"] if n["type"] == "model_provider"]
        self.assertEqual(sorted(tuple(n["countries"] or []) for n in nodes), [("DE",), ("US",)])

    def test_r05_alias_region_applies_to_s3_and_rds(self):
        ev = tf('provider "aws" { region = "eu-central-1" }\nprovider "aws" { alias = "us"\nregion = "us-east-1" }\nresource "aws_s3_bucket" "b" { provider = aws.us }\nresource "aws_db_instance" "db" { provider = aws.us }\n')
        stores = [e for e in ev if e.kind == "iac_store"]
        self.assertTrue(all(e.attributes["country"] == "US" for e in stores))

    def test_r06_disabled_and_filtered_lifecycle_do_not_bound_retention(self):
        ev = tf('resource "aws_s3_bucket_lifecycle_configuration" "x" { bucket = aws_s3_bucket.b.id\nrule { status = "Disabled"\nexpiration { days = 30 } }\nrule { status = "Enabled"\nfilter { prefix = "one/" }\nexpiration { days = 7 } }\n}')
        rules = [e for e in ev if e.kind == "retention_setting"]
        self.assertEqual([e.attributes["bounded"] for e in rules], [False, False])

    def test_r07_function_client_bindings_do_not_leak(self):
        src = """from openai import OpenAI
from anthropic import Anthropic
def one(email):
 client = OpenAI(); client.responses.create(input=email)
def two(email):
 client = Anthropic(); client.messages.create(messages=[email])
"""
        calls = [e.attributes["provider"] for e in PythonAIScanner().scan("m.py", src) if e.kind == "model_call"]
        self.assertEqual(calls, ["OpenAI", "Anthropic"])

    def test_r08_parse_errors_prevent_absence_pass(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"bad.py": "def (:\n"})
            report = run_audit(d, sample_scope(), now="2026-12-11T00:00:00+00:00")
            findings = [f for p in report["packs"] for f in p["findings"] if f["control"] == "log_minimization"]
            self.assertTrue(findings and all(f["outcome"] != "Check passed" for f in findings))

    def test_r09_patch_preserves_safe_kwargs_and_refuses_sensitive_kwargs(self):
        source = "logging.info('%s', email, exc_info=True, extra={'event': 'audit'})\n"
        rewritten = _rewrite_log_call(source, 1)
        self.assertIn("exc_info=True", rewritten)
        self.assertIn("extra={'event': 'audit'}", rewritten)
        with self.assertRaises(PatchError):
            _rewrite_log_call("logging.info('%s', email, extra={'email': email})\n", 1)

    def test_r10_literal_variable_defaults_are_resolved(self):
        ev = tf('variable "retention" { default = 30 }\nresource "aws_cloudwatch_log_group" "logs" { retention_in_days = var.retention }\n')
        setting = next(e for e in ev if e.kind == "retention_setting")
        self.assertEqual((setting.attributes["value"], setting.attributes["retention_state"]), (30, "bounded"))
        unresolved = tf('resource "aws_cloudwatch_log_group" "logs" { retention_in_days = var.missing }\n')
        self.assertEqual(next(e for e in unresolved if e.kind == "iac_log_group").attributes["retention_state"], "unresolved")

