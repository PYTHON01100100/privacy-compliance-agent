import copy
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

SAMPLE = os.path.join(ROOT, "examples", "rag_app")
SAFE = os.path.join(ROOT, "tests", "fixtures", "safe_app")

# Raw synthetic values planted in fixtures; none may appear in any output.
RAW_VALUES = ["1084729357", "2049182633", "0551234987", "0559876123", "layla.synthetic", "omar.synthetic",
              "FAKEFAKEFAKE", "example-corp.invalid"]


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sample_scope():
    return load_json(os.path.join(SAMPLE, "privacy-scope.json"))


def safe_scope():
    return load_json(os.path.join(SAFE, "privacy-scope.json"))


def write_tree(base, files):
    for rel, content in files.items():
        p = os.path.join(base, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(p, mode, **({} if mode == "wb" else {"encoding": "utf-8"})) as fh:
            fh.write(content)


def findings(report, pack_id=None, rule_id=None):
    out = []
    for p in report["packs"]:
        if pack_id and p["pack_id"] != pack_id:
            continue
        for f in p["findings"]:
            if rule_id is None or f["rule_id"] == rule_id:
                out.append(f)
    return out


def with_markets(scope, **markets):
    s = copy.deepcopy(scope)
    for k, v in markets.items():
        s["markets"][k] = v
    return s
