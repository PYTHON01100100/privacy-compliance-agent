"""P2: baseline comparison, report-only CI, gating, suppressions, remediation patches."""
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from helpers import RAW_VALUES, SAMPLE, findings, sample_scope

from privacy_agent.ci import ConfigError, diff, evaluate_gate, github_annotations, load_gate, load_suppressions
from privacy_agent.cli import main
from privacy_agent.engine import run_audit
from privacy_agent.patches import PatchError, suggest

NOW = "2026-12-11T00:00:00+00:00"


def copy_sample(dst):
    shutil.copytree(SAMPLE, dst)
    return dst


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class BaselineTests(unittest.TestCase):
    def test_pull_request_change_report(self):
        with tempfile.TemporaryDirectory() as d:
            proj = copy_sample(os.path.join(d, "proj"))
            base = run_audit(proj, sample_scope(), now=NOW)
            with open(os.path.join(proj, "app.py"), "a", encoding="utf-8") as fh:
                fh.write("\n\ndef notify(phone):\n    logger.warning('sms to %s', phone)\n")
            cur = run_audit(proj, sample_scope(), now=NOW)
            delta = diff(base, cur)
            new_rules = {x["rule_id"] for x in delta["new"]}
            self.assertTrue({"EU-GDPR-MIN-01", "CN-PIPL-MIN-01", "SA-PDPL-MIN-01"} <= new_rules)
            self.assertTrue(all(x["cause"] == "product" for x in delta["new"]))
            self.assertEqual(delta["resolved"], [])
            self.assertEqual(delta["pack_version_changes"], [])

    def test_rule_pack_change_is_attributed(self):
        base = run_audit(SAMPLE, sample_scope(), now=NOW)
        cur = copy.deepcopy(base)
        cur["packs"][2]["pack_version"] = "0.2.0"
        f = cur["packs"][2]["findings"][0]
        f["rule_version"], f["outcome"] = "0.2.0", "Needs evidence" if f["outcome"] != "Needs evidence" else "Potential issue"
        delta = diff(base, cur)
        self.assertEqual(delta["pack_version_changes"], [{"pack_id": "china", "from": "0.1.0", "to": "0.2.0"}])
        self.assertEqual([c["cause"] for c in delta["changed"]], ["rule_pack"])


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_audit(SAMPLE, sample_scope(), now=NOW)

    def test_report_only_by_default(self):
        g = evaluate_gate(self.r, load_gate(None), [])
        self.assertEqual((g["mode"], g["fail"], g["violations"]), ("report-only", False, []))

    def test_enforce_matches_only_configured_findings(self):
        gate = {"mode": "enforce", "fail_on": [{"outcome": "Potential issue", "min_severity": "medium",
                                                "min_confidence": "medium"}], "allow_unverified_rules": False}
        # The only medium/medium potential issue comes from the unverified GDPR pack -> excluded by default.
        g = evaluate_gate(self.r, gate, [])
        self.assertEqual((g["violations"], g["fail"]), ([], False))
        gate["allow_unverified_rules"] = True
        g = evaluate_gate(self.r, gate, [])
        self.assertEqual([v["rule_id"] for v in g["violations"]], ["EU-GDPR-MIN-01"])
        self.assertTrue(g["fail"])
        # lowering the confidence threshold gates verified medium-severity findings, still never Needs evidence
        gate = {"mode": "enforce", "fail_on": [{"outcome": "Potential issue", "min_severity": "medium"}]}
        g = evaluate_gate(self.r, load_gate_dict(gate), [])
        self.assertEqual(sorted(v["rule_id"] for v in g["violations"]), ["CN-PIPL-DEL-01", "SA-PDPL-DEL-01"])
        self.assertTrue(all(v["outcome"] == "Potential issue" for v in g["violations"]))

    def test_only_new_with_baseline(self):
        gate = {"mode": "enforce", "fail_on": [{"outcome": "Potential issue", "only_new": True}]}
        g = evaluate_gate(self.r, load_gate_dict(gate), [], diff(self.r, self.r))
        self.assertFalse(g["fail"])

    def test_suppressions(self):
        with tempfile.TemporaryDirectory() as d:
            target = next(f for f in findings(self.r, "saudi_arabia") if f["outcome"] == "Potential issue")
            p = os.path.join(d, "s.json")
            with open(p, "w") as fh:
                json.dump([{"finding_id": target["finding_id"], "owner": "privacy-team", "reason": "tracked in TICKET-1",
                            "expires": "2027-01-31"},
                           {"rule_id": "CN-PIPL-MIN-01", "owner": "x", "reason": "old", "expires": "2026-01-01"}], fh)
            sups, warns = load_suppressions(p, "2026-12-11")
            self.assertEqual(len(sups), 1)
            self.assertTrue(any("expired" in w for w in warns))
            g = evaluate_gate(self.r, {"mode": "enforce", "fail_on": [{"outcome": "Potential issue"}]}, sups)
            self.assertIn(target["finding_id"], {s["finding_id"] for s in g["suppressed"]})
            self.assertNotIn(target["finding_id"], {v["finding_id"] for v in g["violations"]})
            with open(p, "w") as fh:
                json.dump([{"rule_id": "X", "reason": "no owner", "expires": "2027-01-01"}], fh)
            with self.assertRaises(ConfigError):
                load_suppressions(p, "2026-12-11")

    def test_invalid_gate_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "g.json")
            with open(p, "w") as fh:
                json.dump({"mode": "block-everything"}, fh)
            with self.assertRaises(ConfigError):
                load_gate(p)

    def test_annotations_are_masked(self):
        lines = github_annotations(self.r, evaluate_gate(self.r, load_gate(None), []))
        self.assertTrue(lines)
        self.assertTrue(all(l.startswith("::warning") for l in lines))
        for raw in RAW_VALUES:
            self.assertFalse(any(raw in l for l in lines))


def load_gate_dict(g):
    from privacy_agent.ci import DEFAULT_GATE
    return {**DEFAULT_GATE, **g}


class CICommandTests(unittest.TestCase):
    def test_ci_report_only_exit_zero_and_enforce_exit_one(self):
        with tempfile.TemporaryDirectory() as d:
            scope = os.path.join(SAMPLE, "privacy-scope.json")
            code, out, _ = run_cli("ci", SAMPLE, "--scope", scope, "--out", os.path.join(d, "a"), "--annotations", "github")
            self.assertEqual(code, 0)
            self.assertIn("Gate mode: **report-only**", out)
            self.assertIn("::warning", out)
            gate = os.path.join(d, "gate.json")
            with open(gate, "w") as fh:
                json.dump({"mode": "enforce", "fail_on": [{"outcome": "Potential issue", "min_severity": "medium"}]}, fh)
            code, out, _ = run_cli("ci", SAMPLE, "--scope", scope, "--out", os.path.join(d, "b"), "--gate", gate,
                                   "--baseline", os.path.join(d, "a", "privacy-report.json"))
            self.assertEqual(code, 1)
            self.assertIn("0 new", out)
            for raw in RAW_VALUES:
                self.assertNotIn(raw, out)


class PatchTests(unittest.TestCase):
    def test_log_patch_resolves_finding_in_copy(self):
        with tempfile.TemporaryDirectory() as d:
            proj = copy_sample(os.path.join(d, "proj"))
            r = run_audit(proj, sample_scope(), now=NOW)
            f = findings(r, rule_id="SA-PDPL-MIN-01")[0]
            with open(os.path.join(proj, "app.py"), encoding="utf-8") as fh:
                before = fh.read()
            res = suggest(r, proj, f["finding_id"])
            with open(os.path.join(proj, "app.py"), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), before)                          # target untouched
            self.assertIn("len(str(prompt))", res["diff"])
            self.assertTrue(res["diff"].startswith("--- a/app.py"))
            self.assertTrue(res["validation"]["passed"], res["validation"])
            # apply in the copy and re-audit: the finding is resolved, other findings unaffected
            new_lines = [l[1:] for l in res["diff"].splitlines() if l.startswith("+") and not l.startswith("+++")]
            old_lines = [l[1:] for l in res["diff"].splitlines() if l.startswith("-") and not l.startswith("---")]
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as fh:
                fh.write(before.replace(old_lines[0], new_lines[0]))
            r2 = run_audit(proj, sample_scope(), now=NOW)
            self.assertEqual({x["outcome"] for x in findings(r2, rule_id="SA-PDPL-MIN-01")}, {"Check passed"})
            self.assertEqual(findings(r2, rule_id="SA-PDPL-DEL-01")[0]["outcome"],
                             findings(r, rule_id="SA-PDPL-DEL-01")[0]["outcome"])
            self.assertNotIn("layla", res["diff"])

    def test_unsupported_cases_refused(self):
        r = run_audit(SAMPLE, sample_scope(), now=NOW)
        with self.assertRaises(PatchError):
            suggest(r, SAMPLE, findings(r, rule_id="SA-PDPL-DEL-01")[0]["finding_id"])
        with tempfile.TemporaryDirectory() as d:
            proj = copy_sample(os.path.join(d, "proj"))
            p = os.path.join(proj, "app.py")
            with open(p, encoding="utf-8") as fh:
                src = fh.read()
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(src.replace('logger.info("Sending prompt: %s", prompt)', 'logger.info(f"Sending prompt: {prompt}")'))
            r = run_audit(proj, sample_scope(), now=NOW)
            with self.assertRaises(PatchError):
                suggest(r, proj, findings(r, rule_id="SA-PDPL-MIN-01")[0]["finding_id"])

    def test_patch_cli(self):
        with tempfile.TemporaryDirectory() as d:
            run_cli("audit", SAMPLE, "--scope", os.path.join(SAMPLE, "privacy-scope.json"), "--out", d)
            with open(os.path.join(d, "privacy-report.json"), encoding="utf-8") as fh:
                rep = json.load(fh)
            fid = findings(rep, rule_id="CN-PIPL-MIN-01")[0]["finding_id"]
            code, out, _ = run_cli("patch", "suggest", "--report", os.path.join(d, "privacy-report.json"),
                                   "--target", SAMPLE, "--finding", fid, "--out", os.path.join(d, "fix.patch"))
            self.assertEqual(code, 0)
            self.assertIn("[ok] log call no longer carries", out)
            self.assertIn("target was not modified", out)


if __name__ == "__main__":
    unittest.main()
