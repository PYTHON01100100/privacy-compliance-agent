"""Dependency manifests and configuration files.

A dependency is a *candidate* integration: it is not proof that the SDK is used or
that it receives personal data. Package -> service hints adapted from the
``SERVICES`` table in AliCreating/PDPL ``pdpl-audit/scripts/detect_stack.py``
(MIT, Copyright (c) 2026 pdpl-audit contributors), reduced to Python packages.
Upstream "typical location" strings were not carried over: they were unverified defaults.
"""
from __future__ import annotations


import re
from typing import List

from ..models import Evidence

PY_PACKAGES = {
    "openai": ("OpenAI", "AI/LLM API"),
    "anthropic": ("Anthropic", "AI/LLM API"),
    "google-generativeai": ("Google Gemini API", "AI/LLM API"),
    "google-genai": ("Google Gemini API", "AI/LLM API"),
    "cohere": ("Cohere", "AI/LLM API"),
    "mistralai": ("Mistral AI", "AI/LLM API"),
    "langchain-openai": ("OpenAI (via LangChain)", "AI/LLM API"),
    "langchain-anthropic": ("Anthropic (via LangChain)", "AI/LLM API"),
    "boto3": ("AWS SDK", "cloud (service unknown)"),
    "chromadb": ("Chroma", "vector store (local or server)"),
    "pinecone": ("Pinecone", "vector store (managed service)"),
    "pinecone-client": ("Pinecone", "vector store (managed service)"),
    "weaviate-client": ("Weaviate", "vector store"),
    "qdrant-client": ("Qdrant", "vector store"),
    "sentry-sdk": ("Sentry", "error tracking"),
    "posthog": ("PostHog", "analytics"),
    "mixpanel": ("Mixpanel", "analytics"),
    "twilio": ("Twilio", "SMS/voice"),
    "sendgrid": ("SendGrid", "email"),
    "stripe": ("Stripe", "payments"),
    "datadog": ("Datadog", "logging/APM"),
}
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-\[\]]*)")
RETENTION_KEY = re.compile(r"(?i)\b(retention[_a-z]*|ttl[_a-z]*|expire[_a-z]*|max_age[_a-z]*|purge[_a-z]*)\b\s*[:=]\s*\"?([0-9]+[a-z]*)")


def _deps_from_text(rel: str, text: str) -> List[tuple]:
    out = []
    name = rel.rsplit("/", 1)[-1].lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        for i, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith(("#", "-")):
                continue
            m = _REQ_LINE.match(line)
            if m:
                out.append((m.group(1).split("[")[0].lower().replace("_", "-"), i))
    elif name == "pyproject.toml":
        in_deps = False
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s.startswith("dependencies") and "[" in s:
                in_deps = True
            if in_deps:
                for m in re.finditer(r"[\"']([A-Za-z0-9][A-Za-z0-9._\-]*)", s):
                    out.append((m.group(1).lower().replace("_", "-"), i))
                if "]" in s:
                    in_deps = False
    return out


def scan_file(rel: str, text: str) -> List[Evidence]:
    out: List[Evidence] = []
    for pkg, line in _deps_from_text(rel, text):
        if pkg in PY_PACKAGES:
            svc, cat = PY_PACKAGES[pkg]
            out.append(Evidence(
                kind="dependency_candidate", origin="configuration", basis="inferred", confidence="low",
                summary=f"Dependency '{pkg}' declared: candidate {cat} integration ({svc}); not proof of active processing",
                location={"path": rel, "line": line},
                attributes={"package": pkg, "service": svc, "category": cat},
            ))
    low = rel.lower()
    if low.endswith((".yaml", ".yml", ".toml", ".json", ".ini", ".cfg")) and not low.endswith(
            ("package-lock.json", "pyproject.toml")):
        for i, line in enumerate(text.splitlines(), 1):
            m = RETENTION_KEY.search(line)
            if m:
                out.append(Evidence(
                    kind="retention_setting", origin="configuration", basis="observed", confidence="medium",
                    summary=f"Retention-like setting '{m.group(1)}' = {m.group(2)} in {rel}",
                    location={"path": rel, "line": i, "config_path": m.group(1)},
                    attributes={"target": "config", "setting": m.group(1), "value": m.group(2), "bounded": True,
                                "note": "Key name suggests retention; what it governs must be confirmed."},
                ))
    return out


