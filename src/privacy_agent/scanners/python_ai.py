"""Static analysis of Python AI/LLM/RAG code using ``ast`` (code is parsed, never executed).

Supported analysis (documented limits, see docs/supported-inputs.md):
- Model client construction and calls for the OpenAI, Anthropic (incl. Bedrock/Vertex
  wrappers), Google GenAI, Cohere and Mistral Python SDKs, and boto3 ``bedrock-runtime``.
- Literal outbound HTTP calls through ``requests`` / ``httpx``.
- Intra-procedural, name-based tracking of personal-data-labelled values into prompts,
  log calls and Chroma/LangChain-style vector store writes; redaction helpers clear labels.
- Visible retention/deletion signals: log rotation, vector-store deletes, OpenAI ``store``.

Anything outside these patterns is not seen. A detected call is evidence of a code path,
not proof that personal data is processed in production.
"""
from __future__ import annotations

import ast
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ..models import Evidence
from ..safety import safe_snippet

# module root -> (provider, {client class -> provider override})
SDK_MODULES = {
    "openai": ("OpenAI", {"AzureOpenAI": "Azure OpenAI", "AsyncAzureOpenAI": "Azure OpenAI"}),
    "anthropic": ("Anthropic", {"AnthropicBedrock": "AWS Bedrock (Anthropic models)",
                                "AnthropicVertex": "Google Vertex AI (Anthropic models)"}),
    "google.generativeai": ("Google Gemini API", {}),
    "google.genai": ("Google Gemini API", {}),
    "cohere": ("Cohere", {}),
    "mistralai": ("Mistral AI", {}),
}
# Non-LLM third-party SDKs that send data out (upstream catalogue TP-02 analytics, TP-03 error
# tracking, plus messaging). module -> (service, category, data-sending methods, client classes)
SERVICE_SDKS = {
    "sentry_sdk": ("Sentry", "error tracking",
                   {"init", "set_user", "set_context", "set_extra", "set_tag", "capture_message", "capture_exception"}, set()),
    "posthog": ("PostHog", "analytics", {"capture", "identify", "alias", "set", "group_identify"}, {"Posthog"}),
    "mixpanel": ("Mixpanel", "analytics", {"track", "people_set", "people_set_once", "alias"}, {"Mixpanel"}),
    "segment.analytics": ("Segment", "analytics", {"track", "identify", "page", "group", "alias"}, {"Client"}),
    "analytics": ("Segment", "analytics", {"track", "identify", "page", "group", "alias"}, {"Client"}),
    "twilio": ("Twilio", "SMS/voice", {"create"}, {"Client"}),
    "sendgrid": ("SendGrid", "email", {"send"}, {"SendGridAPIClient"}),
}
CLIENT_CLASSES = {"OpenAI", "AsyncOpenAI", "AzureOpenAI", "AsyncAzureOpenAI", "Anthropic", "AsyncAnthropic",
                  "AnthropicBedrock", "AnthropicVertex", "Client", "ClientV2", "Mistral", "GenerativeModel"}
MODEL_CALL_SUFFIXES = (
    ("chat", "completions", "create"), ("responses", "create"), ("messages", "create"),
    ("completions", "create"), ("embeddings", "create"), ("generate_content",), ("models", "generate_content"),
    ("chat",), ("embed",), ("chat", "complete"), ("invoke_model",), ("converse",),
)
KNOWN_HOSTS = {
    "api.openai.com": "OpenAI", "api.anthropic.com": "Anthropic",
    "generativelanguage.googleapis.com": "Google Gemini API", "api.cohere.com": "Cohere",
    "api.cohere.ai": "Cohere", "api.mistral.ai": "Mistral AI",
}
PROMPT_KWARGS = {"messages", "input", "prompt", "contents", "system", "message", "texts", "body", "documents"}

PII_NAME = re.compile(
    r"(?i)(^|_)(e?mail|email_address|phone|mobile|msisdn|first_?name|last_?name|full_?name|customer_?name|"
    r"patient(_\w+)?|address|street|postcode|zip_?code|dob|birth\w*|ssn|national_?id|iqama|passport|"
    r"id_number|iban|card_?number|user_?profile|profile|customer|patient_record|medical\w*|health\w*|"
    r"diagnos\w*|salary|ip_?address)(_|$)")
NON_PII_NAME = re.compile(r"(?i)(model|file|collection|logger|host|class|func|module|table|column|index|bucket|"
                          r"region|key|env|var|attr|field|tool|domain|server)_?names?$")
FREE_TEXT_NAME = re.compile(r"(?i)^(question|query|user_?input|user_?message|message|chat_?input|utterance|text)$")
PROMPT_NAME = re.compile(r"(?i)(prompt|messages|chat_history|history)")
SANITIZER = re.compile(r"(?i)(redact|mask|anonymi[sz]e|pseudonymi[sz]e|scrub|hash|tokeni[sz]e_pii|strip_pii)")
RETRIEVAL_METHODS = {"query", "similarity_search", "similarity_search_with_score", "get_relevant_documents",
                     "max_marginal_relevance_search", "retrieve", "search"}
VECTOR_WRITE_METHODS = {"add", "upsert", "add_texts", "add_documents", "from_documents", "from_texts"}
VECTOR_CTORS = {"get_or_create_collection", "create_collection", "get_collection", "Chroma", "FAISS",
                "PersistentClient", "Index"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
TIME_KEYS = re.compile(r"(?i)(created|timestamp|expires?|ttl|age|date|updated)")
SUBJECT_KEYS = re.compile(r"(?i)(user_?id|subject|customer_?id|owner|email|account_?id|person)")


def _dotted(node: ast.AST) -> Optional[List[str]]:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return list(reversed(parts))
    if isinstance(node, ast.Call):  # e.g. OpenAI().chat.completions.create
        inner = _dotted(node.func)
        if inner:
            parts.append("()")
            return inner + list(reversed(parts))
    return None


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _env_name(node: Optional[ast.AST]) -> Optional[str]:
    """Return NAME for os.getenv("NAME") / os.environ["NAME"] / os.environ.get("NAME")."""
    if isinstance(node, ast.Call):
        d = _dotted(node.func) or []
        if d[-1:] in (["getenv"], ["get"]) and ("environ" in d or "getenv" in d) and node.args:
            return _const_str(node.args[0])
    if isinstance(node, ast.Subscript):
        d = _dotted(node.value) or []
        if d[-1:] == ["environ"]:
            return _const_str(node.slice if not isinstance(node.slice, ast.Index) else node.slice.value)  # type: ignore[attr-defined]
    return None


def _name_labels(name: str) -> Set[str]:
    if NON_PII_NAME.search(name):
        return set()
    labels = set()
    if PII_NAME.search(name):
        labels.add("personal_data_field:" + name.lower())
    if FREE_TEXT_NAME.match(name):
        labels.add("free_text_user_input")
    return labels


class _FunctionAnalyzer:
    """Very small intra-procedural label propagation."""

    def __init__(self, scanner: "PythonAIScanner", func: ast.AST, rel: str, lines: List[str]):
        self.s = scanner
        self.func = func
        self.rel = rel
        self.lines = lines
        self.labels: Dict[str, Set[str]] = {}
        self.collections: Set[str] = set(scanner.module_collections)
        # Function locals shadow module bindings.  They are deliberately not
        # written back to the scanner, which prevents sibling functions from
        # borrowing each other's clients.
        self.clients: Dict[str, Tuple[str, str]] = (scanner.clients if isinstance(func, ast.Module)
                                                     else dict(scanner.clients))
        if isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for a in func.args.args + func.args.kwonlyargs:
                lab = _name_labels(a.arg)
                if lab:
                    self.labels[a.arg] = lab

    def expr_labels(self, node: Optional[ast.AST]) -> Set[str]:
        if node is None:
            return set()
        if isinstance(node, ast.Name):
            return set(self.labels.get(node.id, set())) | _name_labels(node.id) | (
                {"prompt_content"} if PROMPT_NAME.search(node.id) and node.id in self.labels else set())
        if isinstance(node, ast.Attribute):
            return self.expr_labels(node.value) | _name_labels(node.attr)
        if isinstance(node, ast.Subscript):
            key = _const_str(node.slice if not isinstance(node.slice, ast.Index) else node.slice.value)  # type: ignore[attr-defined]
            return self.expr_labels(node.value) | (_name_labels(key) if key else set())
        if isinstance(node, ast.Call):
            d = _dotted(node.func) or []
            last = d[-1] if d else ""
            if SANITIZER.search(last):
                return {"sanitized"}
            if d == ["len"]:
                return set()  # a length reveals no content
            if last in RETRIEVAL_METHODS and self._is_store_receiver(node.func):
                return {"retrieved_context"}
            if self.s.is_model_call(d, self.clients):
                return {"model_response"}
            out: Set[str] = set()
            for a in node.args:
                out |= self.expr_labels(a)
            for k in node.keywords:
                out |= self.expr_labels(k.value)
            if isinstance(node.func, ast.Attribute):
                out |= self.expr_labels(node.func.value)
            return out
        if isinstance(node, ast.Lambda):
            return set()
        out = set()
        for child in ast.iter_child_nodes(node):
            out |= self.expr_labels(child)
        return out

    def _is_store_receiver(self, func: ast.AST) -> bool:
        if not isinstance(func, ast.Attribute):
            return False
        d = _dotted(func.value) or []
        name = d[-1] if d else ""
        return name in self.collections or bool(re.search(r"(?i)(collection|vector|store|index|retriever|db)", name))

    def run(self) -> None:
        def scoped_nodes(root):
            out = []
            def visit(node, is_root=False):
                if not is_root and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    return
                out.append(node)
                for child in ast.iter_child_nodes(node):
                    visit(child)
            if isinstance(root, ast.Module):
                for stmt in root.body:
                    visit(stmt)
            else:
                for stmt in root.body:
                    visit(stmt)
            return out
        body = scoped_nodes(self.func)
        # Identify clients before inspecting calls, but only in this lexical
        # scope (nested functions are deliberately excluded above).
        for n in body:
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                self.s._maybe_client(n, self.clients)
        # propagate labels to a fixed point (bounded)
        for _ in range(4):
            changed = False
            for n in body:
                targets: List[ast.AST] = []
                value = None
                if isinstance(n, ast.Assign):
                    targets, value = n.targets, n.value
                elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                    targets, value = [n.target], n.value
                elif isinstance(n, ast.For):
                    targets, value = [n.target], n.iter
                if value is None:
                    continue
                lab = self.expr_labels(value)
                if isinstance(value, ast.Call):
                    d = _dotted(value.func) or []
                    if d and d[-1] in VECTOR_CTORS:
                        for t in targets:
                            if isinstance(t, ast.Name):
                                self.collections.add(t.id)
                for t in targets:
                    for nm in [x.id for x in ast.walk(t) if isinstance(x, ast.Name)]:
                        new = set(lab)
                        if PROMPT_NAME.search(nm):
                            new.add("prompt_content")
                        if not new <= self.labels.get(nm, set()):
                            self.labels[nm] = self.labels.get(nm, set()) | new
                            changed = True
            if not changed:
                break
        for n in body:
            if isinstance(n, ast.Call):
                self.s.inspect_call(n, self)


class PythonAIScanner:
    def __init__(self) -> None:
        self.evidence: List[Evidence] = []
        self.module_collections: Set[str] = set()
        self.imports: Dict[str, str] = {}      # alias -> dotted module or module.attr
        self.clients: Dict[str, Tuple[str, str]] = {}  # var name -> (provider, client evidence id)
        self.service_clients: Dict[str, str] = {}      # var name -> SERVICE_SDKS module key
        self.rel = ""
        self.lines: List[str] = []
        self.parse_errors: List[str] = []

    # ------------------------------------------------------------ helpers
    def _provider_for_root(self, root: str) -> Optional[str]:
        target = self.imports.get(root)
        if not target:
            return None
        for mod, (prov, overrides) in SDK_MODULES.items():
            if target == mod or target.startswith(mod + "."):
                cls = target.rsplit(".", 1)[-1]
                return overrides.get(cls, prov)
        return None

    def _service_for_root(self, root: str) -> Optional[str]:
        if root in self.service_clients:
            return self.service_clients[root]
        target = self.imports.get(root)
        if not target:
            return None
        for mod in sorted(SERVICE_SDKS, key=len, reverse=True):
            if target == mod or target.startswith(mod + "."):
                return mod
        return None

    def is_model_call(self, d: List[str], clients: Optional[Dict[str, Tuple[str, str]]] = None) -> bool:
        if not d or len(d) < 2:
            return False
        clients = self.clients if clients is None else clients
        tail = tuple(x for x in d[1:] if x != "()")
        return any(tail[-len(suf):] == suf for suf in MODEL_CALL_SUFFIXES if len(tail) >= len(suf)) and (
            d[0] in clients or self._provider_for_root(d[0]) is not None)

    def _add(self, kind: str, node: ast.AST, summary: str, basis="observed", confidence="high", **attrs) -> Evidence:
        line = getattr(node, "lineno", 1)
        snippet = safe_snippet(self.lines[line - 1]) if 0 < line <= len(self.lines) else ""
        ev = Evidence(kind=kind, origin="static_scan", basis=basis, confidence=confidence, summary=summary,
                      location={"path": self.rel, "line": line}, attributes={**attrs, "snippet": snippet})
        self.evidence.append(ev)
        return ev

    # ------------------------------------------------------------ entry
    def scan(self, rel: str, text: str) -> List[Evidence]:
        self.rel, self.lines = rel, text.splitlines()
        self.imports, self.clients, self.module_collections = {}, {}, set()
        self.service_clients = {}
        start = len(self.evidence)
        try:
            tree = ast.parse(text, filename=rel)
        except (SyntaxError, ValueError):
            self.parse_errors.append(rel)
            return []
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.imports[(a.asname or a.name).split(".")[0] if not a.asname else a.asname] = a.name
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.imports[a.asname or a.name] = f"{n.module}.{a.name}"
        _FunctionAnalyzer(self, tree, rel, self.lines).run()
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _FunctionAnalyzer(self, n, rel, self.lines).run()
        return self.evidence[start:]

    def _maybe_client(self, n: ast.Assign, clients: Optional[Dict[str, Tuple[str, str]]] = None) -> None:
        clients = self.clients if clients is None else clients
        call = n.value
        assert isinstance(call, ast.Call)
        d = _dotted(call.func) or []
        if not d:
            return
        names = [t.id for t in n.targets if isinstance(t, ast.Name)]
        if d[-1] in VECTOR_CTORS or d[-1] == "HttpClient":
            self.module_collections.update(names)
            if d[-1] in ("PersistentClient", "HttpClient", "Index", "Chroma", "FAISS"):
                kw = {k.arg: k.value for k in call.keywords}
                loc = _const_str(kw.get("path")) or _const_str(kw.get("persist_directory"))
                host = _const_str(kw.get("host"))
                hosting = {"PersistentClient": "local disk (same host as the application)",
                           "Chroma": "local/self-hosted", "FAISS": "in-process/local",
                           "HttpClient": f"remote server {host or '(host not literal)'}",
                           "Index": "external managed service (location unknown)"}[d[-1]]
                self._add("vector_store", n, f"Vector store handle created ({'.'.join(d)})",
                          store_api=".".join(d), local_path=loc, hosting=hosting,
                          location_known=d[-1] in ("PersistentClient", "FAISS"))
            return
        root = d[0]
        svc_mod = self._service_for_root(root) if root not in self.service_clients else None
        if svc_mod and d[-1] in SERVICE_SDKS[svc_mod][3]:
            for nm in names:
                self.service_clients[nm] = svc_mod
            return
        provider = self._provider_for_root(root)
        if d[-1] == "client" and root in self.imports and self.imports[root] == "boto3":
            svc = _const_str(call.args[0]) if call.args else _const_str(
                next((k.value for k in call.keywords if k.arg == "service_name"), None))
            if svc in ("bedrock-runtime", "bedrock"):
                kw = {k.arg: k.value for k in call.keywords}
                region = _const_str(kw.get("region_name"))
                env = _env_name(kw.get("region_name"))
                ev = self._add("model_client", n, "AWS Bedrock runtime client created",
                               provider="AWS Bedrock", region=region, region_env_var=env, endpoint_host=None)
                for nm in names:
                    clients[nm] = ("AWS Bedrock", ev.evidence_id)
            return
        if provider is None or d[-1] not in CLIENT_CLASSES:
            return
        kw = {k.arg: k.value for k in call.keywords}
        base = kw.get("base_url") or kw.get("azure_endpoint") or kw.get("endpoint")
        host = None
        base_lit = _const_str(base)
        if base_lit:
            host = urlparse(base_lit).hostname
        env = _env_name(base) if base is not None else None
        region = _const_str(kw.get("aws_region")) or _const_str(kw.get("region"))
        if host and host in KNOWN_HOSTS:
            provider = KNOWN_HOSTS[host]
        elif host:
            provider = f"{provider} SDK -> custom endpoint {host}"
        ev = self._add("model_client", n, f"{provider} client created",
                       provider=provider, endpoint_host=host, endpoint_env_var=env, region=region,
                       custom_endpoint=bool(base is not None))
        for nm in names:
            clients[nm] = (provider, ev.evidence_id)

    # ------------------------------------------------------------ call inspection
    def inspect_call(self, call: ast.Call, fa: _FunctionAnalyzer) -> None:
        d = _dotted(call.func) or []
        if not d:
            return
        last = d[-1]
        if self.is_model_call(d, fa.clients):
            self._model_call(call, d, fa)
            return
        svc_mod = self._service_for_root(d[0])
        if svc_mod and last in SERVICE_SDKS[svc_mod][2] and (len(d) > 1):
            self._service_call(call, d, svc_mod, fa)
            return
        if d[0] in self.imports and self.imports[d[0]] in ("requests", "httpx") and last in (
                "post", "put", "get", "request", "patch"):
            url = _const_str(call.args[0]) if call.args else None
            host = urlparse(url).hostname if url else None
            lab = set()
            for k in call.keywords:
                if k.arg in ("json", "data", "content", "params"):
                    lab |= fa.expr_labels(k.value)
            self._add("outbound_http", call, f"Outbound HTTP {last.upper()} to {host or 'non-literal URL'}",
                      confidence="high" if host else "low", host=host, provider=KNOWN_HOSTS.get(host or ""),
                      data_labels=sorted(lab - {"sanitized"}))
            return
        # logging
        is_log = (last in LOG_METHODS and len(d) >= 2 and re.search(r"(?i)log", d[-2] if d[-2] != "()" else d[0])) \
            or (d == ["print"])
        if is_log:
            lab: Set[str] = set()
            for a in call.args:
                lab |= fa.expr_labels(a)
            for k in call.keywords:
                if k.arg not in ("exc_info", "stack_info", "stacklevel"):
                    lab |= fa.expr_labels(k.value)
            pd = sorted(x for x in lab if x not in ("sanitized",))
            sanitized = "sanitized" in lab
            if pd or sanitized:
                self._add("log_sink", call,
                          "Log call includes " + (", ".join(pd) if pd else "only redacted values"),
                          basis="inferred", confidence="medium" if any(x.startswith("personal_data") for x in pd) else "low",
                          sink="print/stdout" if d == ["print"] else ".".join(d[:-1]), level=last,
                          data_labels=pd, sanitized=sanitized and not pd)
            return
        if last in ("RotatingFileHandler", "TimedRotatingFileHandler"):
            kw = {k.arg: k.value for k in call.keywords}
            backup = kw.get("backupCount")
            bc = backup.value if isinstance(backup, ast.Constant) else None
            when = _const_str(kw.get("when"))
            self._add("retention_setting", call, f"Log rotation configured ({last}, backupCount={bc})",
                      target="local_logs", setting=last, backup_count=bc, when=when,
                      bounded=bool(bc and bc > 0))
            return
        if last == "basicConfig":
            kw = {k.arg: k.value for k in call.keywords}
            fn = _const_str(kw.get("filename"))
            self._add("log_destination", call, f"Logging configured to {'file ' + fn if fn else 'stderr/stdout'}",
                      destination="file" if fn else "stream", filename=fn, rotation=False)
            return
        if isinstance(call.func, ast.Attribute) and fa._is_store_receiver(call.func):
            recv = (_dotted(call.func.value) or ["?"])[-1]
            if last in VECTOR_WRITE_METHODS:
                lab = set()
                for a in call.args:
                    lab |= fa.expr_labels(a)
                for k in call.keywords:
                    lab |= fa.expr_labels(k.value)
                pd = sorted(x for x in lab if x != "sanitized")
                self._add("vector_store_write", call, f"Vector store write via {recv}.{last}",
                          basis="inferred" if pd else "observed", confidence="medium",
                          store=recv, data_labels=pd)
            elif last == "delete":
                kw = {k.arg: k.value for k in call.keywords}
                keys: Set[str] = set()
                for k in ("where", "filter", "ids"):
                    if k in kw:
                        keys |= {c.value for c in ast.walk(kw[k]) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
                        keys |= {x.id for x in ast.walk(kw[k]) if isinstance(x, ast.Name)}
                by_time = any(TIME_KEYS.search(k) for k in keys)
                by_subject = any(SUBJECT_KEYS.search(k) for k in keys)
                self._add("vector_store_delete", call, f"Vector store delete via {recv}.delete "
                          f"({'time-based' if by_time else 'subject-based' if by_subject else 'unscoped filter'})",
                          store=recv, by_time=by_time, by_subject=by_subject)
                if by_time:
                    self._add("retention_setting", call, f"Time-based purge of {recv}", target="vector_store",
                              setting="time_based_delete", bounded=True, store=recv)

    def _service_call(self, call: ast.Call, d: List[str], mod: str, fa: _FunctionAnalyzer) -> None:
        service, category, _, _ = SERVICE_SDKS[mod]
        lab: Set[str] = set()
        for a in call.args:
            lab |= fa.expr_labels(a)
        kw = {k.arg: k.value for k in call.keywords}
        for k in call.keywords:
            if k.arg not in ("dsn", "traces_sample_rate", "environment", "release", "api_key", "project_api_key"):
                lab |= fa.expr_labels(k.value)
        extra = {}
        if mod == "sentry_sdk" and d[-1] == "init":
            v = kw.get("send_default_pii")
            extra["send_default_pii"] = v.value if isinstance(v, ast.Constant) else None
            if extra["send_default_pii"] is True:
                lab.add("personal_data_field:send_default_pii")   # request user, IP, cookies, headers
        pd = sorted(x for x in lab if x not in ("sanitized", "model_response"))
        method = ".".join(x for x in d[1:] if x != "()")
        self._add("service_call", call, f"Data sent to {service} ({category}) via {method}",
                  basis="inferred" if pd else "observed", confidence="medium",
                  provider=service, category=category, method=method, data_labels=pd, **extra)

    def _model_call(self, call: ast.Call, d: List[str], fa: _FunctionAnalyzer) -> None:
        root = d[0]
        if root in fa.clients:
            provider, client_ev = fa.clients[root]
            basis = "client_type"
        else:
            provider, client_ev, basis = self._provider_for_root(root) or "unknown", None, "module"
        lab: Set[str] = set()
        for k in call.keywords:
            if k.arg in PROMPT_KWARGS:
                lab |= fa.expr_labels(k.value)
        for a in call.args:
            lab |= fa.expr_labels(a)
        pd = sorted(x for x in lab if x not in ("sanitized", "model_response"))
        kw = {k.arg: k.value for k in call.keywords}
        store = kw.get("store")
        store_val = store.value if isinstance(store, ast.Constant) else None
        api = ".".join(x for x in d[1:] if x != "()")
        ev = self._add("model_call", call, f"Call to {provider} ({api})", provider=provider,
                       provider_basis=basis, client_evidence_id=client_ev, api=api, data_labels=pd,
                       store_param=store_val,
                       function=getattr(fa.func, "name", "<module>"))
        if store_val is not None:
            self._add("retention_setting", call, f"OpenAI request parameter store={store_val}",
                      target="provider_request", setting="store", value=store_val, bounded=None,
                      note="Application request setting only; does not establish provider-side retention, "
                           "abuse-monitoring retention or zero-data-retention terms.",
                      model_call_evidence_id=ev.evidence_id)
