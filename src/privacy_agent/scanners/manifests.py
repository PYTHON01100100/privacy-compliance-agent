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
# JavaScript/TypeScript dependency names (substring match), from upstream detect_stack.py SERVICES.
# Upstream "typical location" strings are deliberately not included (unverified defaults).
JS_SERVICES = [
    ("posthog", "PostHog", "analytics"), ("mixpanel", "Mixpanel", "analytics"), ("amplitude", "Amplitude", "analytics"),
    ("@segment", "Segment", "analytics/CDP"), ("google-analytics", "Google Analytics", "analytics"),
    ("@vercel/analytics", "Vercel Analytics", "analytics"), ("firebase", "Firebase/Google", "backend/analytics/push"),
    ("@sentry", "Sentry", "error tracking"), ("bugsnag", "Bugsnag", "error tracking"), ("datadog", "Datadog", "logging/APM"),
    ("logrocket", "LogRocket", "session replay"), ("hotjar", "Hotjar", "session replay"),
    ("@microsoft/clarity", "Microsoft Clarity", "session replay"), ("fullstory", "FullStory", "session replay"),
    ("openai", "OpenAI", "AI/LLM API"), ("@anthropic-ai", "Anthropic", "AI/LLM API"),
    ("@ai-sdk", "Vercel AI SDK (provider varies)", "AI/LLM API"), ("@google/genai", "Google Gemini API", "AI/LLM API"),
    ("@google/generative-ai", "Google Gemini API", "AI/LLM API"), ("cohere", "Cohere", "AI/LLM API"),
    ("@supabase", "Supabase", "database/auth/storage"), ("@prisma", "Prisma (DB via DATABASE_URL)", "database ORM"),
    ("mongoose", "MongoDB", "database"), ("mongodb", "MongoDB", "database"), ("@planetscale", "PlanetScale", "database"),
    ("@neondatabase", "Neon", "database"), ("@upstash", "Upstash", "database/cache"), ("@aws-sdk", "AWS SDK", "cloud"),
    ("aws-sdk", "AWS SDK", "cloud"), ("@google-cloud", "Google Cloud", "cloud"), ("@azure", "Azure", "cloud"),
    ("stripe", "Stripe", "payments"), ("moyasar", "Moyasar", "payments"), ("tap-payments", "Tap Payments", "payments"),
    ("hyperpay", "HyperPay", "payments"), ("checkout-sdk", "Checkout.com", "payments"), ("tabby", "Tabby", "BNPL"),
    ("tamara", "Tamara", "BNPL"), ("twilio", "Twilio", "SMS/voice"), ("unifonic", "Unifonic", "SMS"),
    ("msegat", "Msegat", "SMS"), ("@sendgrid", "SendGrid", "email"), ("resend", "Resend", "email"),
    ("mailgun", "Mailgun", "email"), ("postmark", "Postmark", "email"), ("nodemailer", "SMTP (provider varies)", "email"),
    ("intercom", "Intercom", "support/CRM"), ("zendesk", "Zendesk", "support"), ("hubspot", "HubSpot", "CRM"),
    ("@clerk", "Clerk", "auth"), ("auth0", "Auth0", "auth"), ("next-auth", "NextAuth/Auth.js", "auth"),
    ("onesignal", "OneSignal", "push"), ("expo-notifications", "Expo Push", "push"),
    ("react-native-purchases", "RevenueCat", "subscriptions"), ("algolia", "Algolia", "search"),
    ("cloudinary", "Cloudinary", "media"), ("uploadthing", "UploadThing", "file storage"),
    ("@vercel/blob", "Vercel Blob", "file storage"), ("fbsdk", "Meta SDK", "ads/analytics"),
    ("appsflyer", "AppsFlyer", "attribution"), ("react-native-adjust", "Adjust", "attribution"),
    ("react-native-branch", "Branch", "attribution"),
]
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


def _package_json(rel: str, text: str) -> List[Evidence]:
    import json
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out, seen = [], set()
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for pkg in sorted(deps):
            low = pkg.lower()
            for key, svc, cat in JS_SERVICES:
                if key in low and (svc, pkg) not in seen:
                    seen.add((svc, pkg))
                    line = next((i for i, l in enumerate(lines, 1) if f'"{pkg}"' in l), 1)
                    out.append(Evidence(
                        kind="dependency_candidate", origin="configuration", basis="inferred", confidence="low",
                        summary=f"Dependency '{pkg}' ({section}) declared: candidate {cat} integration ({svc}); "
                                "not proof of active processing (JavaScript code is not analysed)",
                        location={"path": rel, "line": line},
                        attributes={"package": pkg, "service": svc, "category": cat, "ecosystem": "npm",
                                    "dev_only": section == "devDependencies"}))
                    break
    return out


def scan_file(rel: str, text: str) -> List[Evidence]:
    out: List[Evidence] = []
    if rel.rsplit("/", 1)[-1] == "package.json" and "/node_modules/" not in "/" + rel:
        out += _package_json(rel, text)
    for pkg, line in _deps_from_text(rel, text):
        if pkg in PY_PACKAGES:
            svc, cat = PY_PACKAGES[pkg]
            out.append(Evidence(
                kind="dependency_candidate", origin="configuration", basis="inferred", confidence="low",
                summary=f"Dependency '{pkg}' declared: candidate {cat} integration ({svc}); not proof of active processing",
                location={"path": rel, "line": line},
                attributes={"package": pkg, "service": svc, "category": cat, "ecosystem": "pypi"},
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


