"""P1: Python AI/LLM scanner - known issues, safe patterns, unsupported/uncertain cases."""
import os
import unittest

from helpers import SAFE, SAMPLE

from privacy_agent.scanners.manifests import scan_file as scan_manifest
from privacy_agent.scanners.python_ai import PythonAIScanner


def scan(src, rel="m.py"):
    return PythonAIScanner().scan(rel, src)


def kinds(evs, kind):
    return [e for e in evs if e.kind == kind]


class SampleAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(SAMPLE, "app.py"), encoding="utf-8") as fh:
            cls.ev = scan(fh.read(), "app.py")

    def test_model_call_and_provider(self):
        calls = kinds(self.ev, "model_call")
        self.assertEqual(len(calls), 1)
        c = calls[0]
        self.assertEqual(c.attributes["provider"], "OpenAI")
        self.assertEqual(c.attributes["provider_basis"], "client_type")
        self.assertEqual(c.location, {"path": "app.py", "line": 31})
        self.assertIn("personal_data_field:user_email", c.attributes["data_labels"])
        self.assertIn("personal_data_field:full_name", c.attributes["data_labels"])
        self.assertIn("retrieved_context", c.attributes["data_labels"])

    def test_store_false_is_recorded_but_not_zdr(self):
        rs = [e for e in kinds(self.ev, "retention_setting") if e.attributes["target"] == "provider_request"]
        self.assertEqual(len(rs), 1)
        self.assertIs(rs[0].attributes["value"], False)
        self.assertIn("does not establish", rs[0].attributes["note"])

    def test_log_sink_with_pii(self):
        logs = kinds(self.ev, "log_sink")
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0].location["line"], 30)
        self.assertEqual(logs[0].basis, "inferred")

    def test_vector_store_write_without_delete(self):
        self.assertEqual(len(kinds(self.ev, "vector_store_write")), 1)
        self.assertEqual(kinds(self.ev, "vector_store_delete"), [])
        self.assertIn("personal_data_field:customer_email", kinds(self.ev, "vector_store_write")[0].attributes["data_labels"])


class SafePatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(SAFE, "app.py"), encoding="utf-8") as fh:
            cls.ev = scan(fh.read(), "app.py")

    def test_redacted_logs_are_sanitized_and_non_pii_logs_ignored(self):
        logs = kinds(self.ev, "log_sink")
        self.assertEqual(len(logs), 1)  # model_name log is not personal data
        self.assertTrue(logs[0].attributes["sanitized"])
        self.assertEqual(logs[0].attributes["data_labels"], [])

    def test_redacted_prompt_has_no_pd_labels(self):
        call = kinds(self.ev, "model_call")[0]
        self.assertEqual(call.attributes["provider"], "Anthropic")
        self.assertEqual(call.attributes["data_labels"], [])

    def test_subject_and_time_deletes(self):
        dels = kinds(self.ev, "vector_store_delete")
        self.assertEqual(sorted((d.attributes["by_subject"], d.attributes["by_time"]) for d in dels),
                         [(False, True), (True, False)])
        self.assertTrue(any(e.attributes.get("target") == "local_logs" and e.attributes["bounded"]
                            for e in kinds(self.ev, "retention_setting")))


class EdgeCaseTests(unittest.TestCase):
    def test_unparseable_file_is_reported_not_crashing(self):
        s = PythonAIScanner()
        self.assertEqual(s.scan("bad.py", "def (:\n"), [])
        self.assertEqual(s.parse_errors, ["bad.py"])

    def test_custom_endpoint_and_env_names_only(self):
        ev = scan("import os\nfrom openai import OpenAI\n"
                  "c = OpenAI(base_url=os.getenv('LLM_BASE_URL'))\n"
                  "d = OpenAI(base_url='https://llm.internal.invalid/v1')\n"
                  "def f(email):\n    return d.chat.completions.create(model='m', messages=[{'content': email}])\n")
        clients = kinds(ev, "model_client")
        self.assertEqual(clients[0].attributes["endpoint_env_var"], "LLM_BASE_URL")
        self.assertTrue(clients[0].attributes["custom_endpoint"])
        self.assertIn("custom endpoint llm.internal.invalid", clients[1].attributes["provider"])

    def test_bedrock_region_is_captured(self):
        ev = scan("import boto3\nbr = boto3.client('bedrock-runtime', region_name='me-central-1')\n"
                  "def f(q):\n    return br.converse(modelId='x', messages=[q])\n")
        self.assertEqual(kinds(ev, "model_client")[0].attributes["region"], "me-central-1")
        self.assertEqual(kinds(ev, "model_call")[0].attributes["provider"], "AWS Bedrock")

    def test_unrelated_create_calls_are_not_model_calls(self):
        ev = scan("import stripe\nclass X:\n    pass\n"
                  "def f(email):\n    stripe.Customer.create(email=email)\n    x = X()\n    x.messages.create(email)\n")
        self.assertEqual(kinds(ev, "model_call"), [])

    def test_outbound_http_unknown_host(self):
        ev = scan("import requests\ndef f(phone):\n    requests.post('https://hooks.unknown.invalid/x', json={'p': phone})\n")
        h = kinds(ev, "outbound_http")[0]
        self.assertEqual(h.attributes["host"], "hooks.unknown.invalid")
        self.assertIsNone(h.attributes["provider"])
        self.assertIn("personal_data_field:phone", h.attributes["data_labels"])

    def test_dependency_is_candidate_only(self):
        ev = scan_manifest("requirements.txt", "openai==1.0\n# comment\nrequests\n")
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].basis, "inferred")
        self.assertIn("not proof", ev[0].summary)


if __name__ == "__main__":
    unittest.main()
