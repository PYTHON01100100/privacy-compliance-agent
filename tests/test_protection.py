"""P0: audit-input protection - path boundaries, exclusions, bounds, masking, no network, no execution."""
import json
import os
import socket
import tempfile
import unittest

from helpers import RAW_VALUES, SAMPLE, sample_scope, write_tree

from privacy_agent.collect import collect
from privacy_agent.engine import run_audit
from privacy_agent.report import to_json, to_markdown
from privacy_agent.safety import ScanLimits, WalkReport, iter_files, mask_text, mask_value
from privacy_agent.scanners import pii, secrets


class WalkerTests(unittest.TestCase):
    def test_default_exclusions_and_sensitive_files(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {
                "app.py": "x = 1\n",
                "ref/PDPL/scan.py": "SECRET_SENTINEL_REF = 1\n",
                "node_modules/m/index.py": "y = 2\n",
                "privacy-agent-out/privacy-report.json": "{}",
                ".env": "OPENAI_API_KEY=SENTINEL_ENV_VALUE\n",
                "keys/server.pem": "SENTINEL_PEM\n",
                "infra/terraform.tfstate": "SENTINEL_STATE\n",
                ".env.example": "OPENAI_API_KEY=\n",
            })
            rep = WalkReport()
            files = dict(iter_files(d, report=rep))
            self.assertIn("app.py", files)
            self.assertIn(".env.example", files)
            for f in files:
                self.assertFalse(f.startswith(("ref/", "node_modules/", "privacy-agent-out/")), f)
            self.assertTrue(all("SENTINEL" not in t for t in files.values()))
            self.assertEqual(sorted(rep.skipped_sensitive), [".env", "infra/terraform.tfstate", "keys/server.pem"])
            self.assertIn("ref", rep.skipped_excluded)

    def test_custom_excludes(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"a/keep.py": "", "legacy/old.py": "", "a/gen_pb2.py": ""})
            files = dict(iter_files(d, excludes=["legacy", "*_pb2.py"]))
            self.assertEqual(sorted(files), ["a/keep.py"])

    def test_size_count_and_binary_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, {"big.txt": "a" * 2000, "bin.dat": b"\x00\x01\x02", "a.py": "", "b.py": "", "c.py": ""})
            rep = WalkReport()
            files = dict(iter_files(d, limits=ScanLimits(max_file_bytes=1000, max_files=2), report=rep))
            self.assertIn("big.txt", rep.skipped_large)
            self.assertEqual(len(files), 2)
            self.assertTrue(rep.truncated)
            rep2 = WalkReport()
            dict(iter_files(d, report=rep2))
            self.assertIn("bin.dat", rep2.skipped_binary)

    def test_symlinks_not_followed(self):
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as d:
            write_tree(outside, {"secret.py": "LEAK = 'SENTINEL_OUTSIDE'\n"})
            write_tree(d, {"app.py": ""})
            try:
                os.symlink(os.path.join(outside, "secret.py"), os.path.join(d, "link.py"))
                os.symlink(outside, os.path.join(d, "linkdir"), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not permitted on this system")
            rep = WalkReport()
            files = dict(iter_files(d, report=rep))
            self.assertEqual(list(files), ["app.py"])
            self.assertEqual(sorted(rep.skipped_symlinks), ["link.py", "linkdir"])

    def test_root_must_be_directory(self):
        from privacy_agent.safety import ScanRootError, resolve_root
        with self.assertRaises(ScanRootError):
            resolve_root(os.path.join(SAMPLE, "app.py"))


class MaskingTests(unittest.TestCase):
    def test_mask_value(self):
        self.assertEqual(mask_value("1084729357"), "10••••••57")
        self.assertNotIn("abc", mask_value("abc"))

    def test_mask_text_covers_pii_and_secrets(self):
        text = ("email layla.synthetic@example-corp.invalid id 1084729357 phone +966551234987 "
                "key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 aws AKIAABCDEFGHIJKLMNOP password='hunter2hunter2'")
        out = mask_text(text)
        for raw in ("layla.synthetic", "1084729357", "551234987", "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
                    "AKIAABCDEFGHIJKLMNOP", "hunter2hunter2"):
            self.assertNotIn(raw, out)

    def test_secret_scanner_withholds_values(self):
        ev = secrets.scan_file("cfg.py", "TOKEN = 'x'\napi_key = \"realsecretvalue123\"\nk='sk-ant-" + "A" * 30 + "'\n")
        self.assertEqual([e.attributes["secret_type"] for e in ev], ["generic_secret_assignment", "anthropic_key"])
        blob = json.dumps([e.to_dict() for e in ev])
        self.assertNotIn("realsecretvalue123", blob)
        self.assertNotIn("A" * 30, blob)

    def test_secret_placeholders_ignored(self):
        self.assertEqual(secrets.scan_file("a.py", "password = 'changeme-please'\n"), [])


class PIITests(unittest.TestCase):
    def test_validators(self):
        self.assertTrue(pii.luhn_ok("1084729357"))
        self.assertFalse(pii.luhn_ok("1084729358"))
        self.assertTrue(pii.iban_ok("GB82WEST12345698765432"))
        self.assertFalse(pii.iban_ok("GB82WEST12345698765433"))
        self.assertTrue(pii.cn_id_ok("11010519491231002X"))
        self.assertFalse(pii.cn_id_ok("110105194912310021"))

    def test_classify_and_ignore(self):
        types = {t for t, _, _ in pii.classify("a@example.com b@corp.invalid 1084729357 1084729358 0551234987")}
        self.assertEqual(types, {"email", "saudi_national_id", "saudi_mobile"})
        self.assertEqual([t for t, _, test in pii.classify("0500000000") if test], ["saudi_mobile"])

    def test_scan_file_masks_and_counts(self):
        with open(os.path.join(SAMPLE, "data", "sample_tickets.csv"), encoding="utf-8") as fh:
            ev = pii.scan_file("data/sample_tickets.csv", fh.read())
        self.assertEqual(len(ev), 1)
        a = ev[0].attributes
        self.assertEqual(a["counts"]["saudi_national_id"], 1)
        self.assertEqual(a["counts"]["saudi_iqama"], 1)
        self.assertIn("identity_document", a["sensitive_headers"])
        blob = json.dumps(ev[0].to_dict())
        for raw in RAW_VALUES:
            self.assertNotIn(raw, blob)

    def test_non_data_files_ignored(self):
        self.assertEqual(pii.scan_file("logo.svg", "contact a@corp.invalid"), [])


class LocalOnlyTests(unittest.TestCase):
    def test_audit_makes_no_network_connections(self):
        real = socket.socket

        def boom(*a, **k):
            raise AssertionError("network access attempted")
        socket.socket = boom
        try:
            report = run_audit(SAMPLE, sample_scope(), now="2026-12-11T00:00:00+00:00")
        finally:
            socket.socket = real
        self.assertFalse(report["tool"]["external_calls"])

    def test_target_code_is_never_executed(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "EXECUTED")
            write_tree(d, {"evil.py": f"open({marker!r}, 'w').write('x')\nraise SystemExit(1)\n",
                           "setup.py": f"open({marker!r}, 'w').write('x')\n",
                           "conftest.py": f"open({marker!r}, 'w').write('x')\n"})
            collect(d, {"schema_version": "1"})
            self.assertFalse(os.path.exists(marker))

    def test_reports_contain_no_raw_values(self):
        report = run_audit(SAMPLE, sample_scope(), now="2026-12-11T00:00:00+00:00")
        for blob in (to_json(report), to_markdown(report)):
            for raw in RAW_VALUES:
                self.assertNotIn(raw, blob)
        self.assertTrue(any(e["kind"] == "sensitive_file_present" and e["location"]["path"] == ".env"
                            for e in report["evidence"]))


if __name__ == "__main__":
    unittest.main()
