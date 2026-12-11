"""Terraform (AWS) configuration inspection - declared infrastructure only.

Everything produced here describes what the IaC *declares*. It is never treated as
the deployed state: modules, workspaces, -var overrides, drift and resources created
outside Terraform are not visible. Only literal values and ``var.x`` with literal
defaults are resolved.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from ..models import Evidence

STATE = "declared_iac"
STATE_NOTE = "Declared in Terraform; deployed state not verified."
_BLOCK = re.compile(r'^\s*(resource|data|provider|variable|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{', re.M)
_ATTR = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$')
_NESTED = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{\s*$')


def _strip_comments(text: str) -> str:
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _block_body(text: str, start: int) -> Tuple[str, int]:
    depth, i, in_str = 0, start, False
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i
        i += 1
    raise ValueError("unbalanced braces")


def _parse_body(body: str) -> Dict[str, Any]:
    """Flatten attributes; nested blocks become 'block.attr' keys (first occurrence wins)."""
    attrs: Dict[str, Any] = {}
    stack: List[str] = []
    for line in body.splitlines():
        s = line.strip()
        if not s:
            continue
        m = _NESTED.match(line)
        if m:
            stack.append(m.group(1))
            continue
        if s == "}":
            if stack:
                stack.pop()
            continue
        m = _ATTR.match(line)
        if m:
            key = ".".join(stack + [m.group(1)])
            attrs.setdefault(key, _value(m.group(2)))
    return attrs


def _value(raw: str) -> Any:
    raw = raw.strip().rstrip(",")
    if raw.startswith('"') and raw.endswith('"') and "${" not in raw:
        return raw[1:-1]
    if raw in ("true", "false"):
        return raw == "true"
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    return {"expr": raw}


class TerraformScanner:
    def __init__(self, regions: Optional[Dict[str, Any]] = None):
        if regions is None:
            with open(os.path.join(os.path.dirname(__file__), "..", "data", "regions.json"), encoding="utf-8") as fh:
                regions = json.load(fh)
        self.region_map = regions["aws"]["regions"]
        self.blocks: List[Dict[str, Any]] = []
        self.parse_errors: List[str] = []

    def add_file(self, rel: str, text: str) -> None:
        try:
            clean = _strip_comments(text)
            for m in _BLOCK.finditer(clean):
                body, end = _block_body(clean, m.end() - 1)
                line = clean.count("\n", 0, m.start()) + 1
                self.blocks.append({"kind": m.group(1), "type": m.group(2), "name": m.group(3),
                                    "attrs": _parse_body(body), "body": body, "path": rel, "line": line})
        except ValueError:
            self.parse_errors.append(rel)

    def _resolve(self, v: Any) -> Any:
        if isinstance(v, dict) and "expr" in v:
            m = re.fullmatch(r"var\.([A-Za-z0-9_]+)", v["expr"])
            if m:
                for b in self.blocks:
                    if b["kind"] == "variable" and b["type"] == m.group(1) and "default" in b["attrs"]:
                        d = b["attrs"]["default"]
                        return d if not isinstance(d, dict) else None
            return None
        return v

    def _ev(self, b, kind, summary, confidence="high", **attrs) -> Evidence:
        return Evidence(kind=kind, origin="configuration", basis="declared", confidence=confidence,
                        summary=summary, location={"path": b["path"], "line": b["line"],
                                                   "config_path": f"{b['type']}.{b['name']}" if b["name"] else b["type"]},
                        attributes={**attrs, "state": STATE, "state_note": STATE_NOTE})

    def finish(self) -> List[Evidence]:
        out: List[Evidence] = []
        default_region = None
        provider_regions: Dict[str, Any] = {}
        for b in self.blocks:
            if b["kind"] == "provider" and b["type"] == "aws":
                raw = b["attrs"].get("region")
                region = self._resolve(raw)
                info = self.region_map.get(region) if isinstance(region, str) else None
                if "alias" not in b["attrs"] and default_region is None:
                    default_region = region
                alias = self._resolve(b["attrs"].get("alias"))
                provider_regions["aws" + ("." + alias if isinstance(alias, str) else "")] = region
                out.append(self._ev(
                    b, "iac_region",
                    f"AWS provider region {region or 'not resolvable from literals'}"
                    + (f" = {info['name']} ({info['country']})" if info else ""),
                    confidence="high" if info else "low", provider="aws", region=region,
                    country=info["country"] if info else None,
                    region_mapping_verified=bool(info and info["verified"]),
                    alias=alias))
        buckets = {b["name"]: b for b in self.blocks if b["kind"] == "resource" and b["type"] == "aws_s3_bucket"}

        def bucket_ref(attrs) -> Optional[str]:
            v = attrs.get("bucket")
            if isinstance(v, dict):
                m = re.match(r"aws_s3_bucket\.([A-Za-z0-9_\-]+)\.", v["expr"])
                return m.group(1) if m else None
            return None

        def resource_region(block):
            raw = block["attrs"].get("provider")
            if raw is None:
                return default_region
            ref = raw.get("expr") if isinstance(raw, dict) else raw
            return provider_regions.get(ref) if isinstance(ref, str) else None

        for name, b in buckets.items():
            region = resource_region(b)
            info = self.region_map.get(region) if isinstance(region, str) else None
            out.append(self._ev(b, "iac_store", f"S3 bucket '{name}' declared (region {region or 'unknown'})",
                                resource_type="aws_s3_bucket", name=name, region=region, country=info["country"] if info else None))
        controls = {n: {"public_block": None, "encryption": None, "expiration_days": None} for n in buckets}
        for b in self.blocks:
            if b["kind"] != "resource":
                continue
            a = b["attrs"]
            t = b["type"]
            if t == "aws_s3_bucket_public_access_block":
                ref = bucket_ref(a)
                flags = [a.get(k) for k in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                                            "restrict_public_buckets")]
                if ref in controls:
                    controls[ref]["public_block"] = all(f is True for f in flags)
            elif t == "aws_s3_bucket_server_side_encryption_configuration":
                ref = bucket_ref(a)
                alg = next((v for k, v in a.items() if k.endswith("sse_algorithm")), None)
                if ref in controls:
                    controls[ref]["encryption"] = alg
            elif t == "aws_s3_bucket_lifecycle_configuration":
                ref = bucket_ref(a)
                rules = []
                body = b.get("body", "")
                for m in re.finditer(r"\brule\s*\{", body):
                    rule_body, _ = _block_body(body, m.end() - 1)
                    ra = _parse_body(rule_body)
                    days = self._resolve(next((v for k, v in ra.items() if k.endswith("expiration.days")), None))
                    status = self._resolve(ra.get("status"))
                    restricted = any(k.startswith("filter.") or k == "prefix" for k in ra)
                    rules.append((days, status, restricted))
                if not rules:
                    rules = [(None, None, False)]
                for days, status, restricted in rules:
                    bounded = isinstance(days, int) and days > 0 and status == "Enabled" and not restricted
                    if ref in controls and bounded:
                        controls[ref]["expiration_days"] = days
                    out.append(self._ev(b, "retention_setting", f"S3 lifecycle expiration {days if isinstance(days, int) else 'not resolvable'} days for bucket '{ref or 'unknown'}' (status {status or 'not resolvable'})",
                                        target=f"s3:{ref}" if ref else "s3:unknown", setting="lifecycle_expiration", value=days,
                                        bounded=bounded, lifecycle_status=status, coverage="whole_bucket" if not restricted else "restricted"))
            elif t == "aws_cloudwatch_log_group":
                raw_days = a.get("retention_in_days")
                days = self._resolve(raw_days)
                state = "bounded" if isinstance(days, int) and days > 0 else ("explicit_zero" if days == 0 else ("absent" if raw_days is None else "unresolved"))
                out.append(self._ev(b, "retention_setting" if state == "bounded" else "iac_log_group",
                                    f"CloudWatch log group '{b['name']}' retention "
                                    + (f"{days} days" if state == "bounded" else ("explicit zero (never expire)" if state == "explicit_zero" else ("not set (never expire)" if state == "absent" else "not resolvable from supported literals"))),
                                    target="cloud_logs", setting="retention_in_days", value=days,
                                    bounded=state == "bounded", retention_state=state, name=b["name"]))
            elif t == "aws_db_instance":
                region = resource_region(b)
                info = self.region_map.get(region) if isinstance(region, str) else None
                out.append(self._ev(b, "iac_store", f"RDS instance '{b['name']}' declared (region {region or 'unknown'})",
                                    resource_type=t, name=b["name"], region=region, country=info["country"] if info else None,
                                    storage_encrypted=a.get("storage_encrypted"),
                                    publicly_accessible=a.get("publicly_accessible"),
                                    backup_retention_period=a.get("backup_retention_period")))
        for name, c in controls.items():
            b = buckets[name]
            out.append(self._ev(b, "iac_bucket_controls", f"S3 bucket '{name}' controls: public access block="
                                f"{c['public_block']}, encryption={c['encryption']}, expiration={c['expiration_days']}",
                                bucket=name, **c))
        return out
