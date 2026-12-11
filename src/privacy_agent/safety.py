"""Audit-input protection: bounded, symlink-safe file discovery and masking.

The scanner never executes target code, never follows symlinks, never opens
files that are likely to hold credentials, and bounds the number and size of
files it reads. Everything that leaves the scanner as text passes through
``mask_text``.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

# Directories never descended into. ``ref`` holds upstream reference material in
# this project layout and is excluded from target scans by default.
DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", ".next", ".nuxt",
    ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox",
    ".terraform", ".idea", ".vscode", "coverage", "target", ".gradle", "Pods",
    "ref", "privacy-agent-out", ".privacy-agent",
}
# Files whose content is likely to be secrets; their presence is recorded but they are not opened.
SENSITIVE_FILE_PATTERNS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "id_rsa*", "id_ed25519*",
    "*.tfstate", "*.tfstate.*", "credentials", "credentials.json", "*.kdbx", ".netrc", ".npmrc", ".pypirc",
)
# Templates that are conventionally free of real values.
SENSITIVE_ALLOW = ("*.example", "*.sample", "*.template")
DEFAULT_MAX_FILE_BYTES = 1_000_000
DEFAULT_MAX_FILES = 5_000
DEFAULT_MAX_TOTAL_BYTES = 50_000_000


@dataclass
class ScanLimits:
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_files: int = DEFAULT_MAX_FILES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES


@dataclass
class WalkReport:
    files_read: int = 0
    bytes_read: int = 0
    skipped_symlinks: List[str] = field(default_factory=list)
    skipped_sensitive: List[str] = field(default_factory=list)
    skipped_large: List[str] = field(default_factory=list)
    skipped_binary: List[str] = field(default_factory=list)
    skipped_excluded: List[str] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "files_read": self.files_read,
            "bytes_read": self.bytes_read,
            "skipped_symlinks": sorted(self.skipped_symlinks),
            "skipped_sensitive_files_not_opened": sorted(self.skipped_sensitive),
            "skipped_over_size_limit": sorted(self.skipped_large),
            "skipped_binary": sorted(self.skipped_binary),
            "excluded_paths": sorted(self.skipped_excluded),
            "file_limit_reached": self.truncated,
        }


class ScanRootError(ValueError):
    pass


def resolve_root(path: str) -> str:
    root = os.path.realpath(os.path.abspath(path))
    if not os.path.isdir(root):
        raise ScanRootError("scan root is not a directory")
    return root


def _matches(name: str, patterns) -> bool:
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def is_sensitive_file(name: str) -> bool:
    low = name.lower()
    if _matches(low, SENSITIVE_ALLOW):
        return False
    return _matches(low, SENSITIVE_FILE_PATTERNS)


def is_within(root: str, path: str) -> bool:
    real = os.path.realpath(path)
    try:
        return os.path.commonpath([root, real]) == root
    except ValueError:  # different drives on Windows
        return False


def iter_files(
    root: str,
    limits: Optional[ScanLimits] = None,
    excludes: Optional[List[str]] = None,
    report: Optional[WalkReport] = None,
    extensions: Optional[set] = None,
) -> Iterator[Tuple[str, str]]:
    """Yield (relative_posix_path, text) for readable text files under root.

    ``excludes`` are glob patterns matched against relative POSIX paths and
    directory names. Symlinks (files and directories) are never followed.
    """
    limits = limits or ScanLimits()
    report = report if report is not None else WalkReport()
    excludes = list(excludes or [])
    root = resolve_root(root)

    def excluded(rel: str, name: str) -> bool:
        return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in excludes)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                report.skipped_symlinks.append(rel)
            elif d in DEFAULT_EXCLUDED_DIRS or excluded(rel, d):
                report.skipped_excluded.append(rel)
            else:
                keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full) or not is_within(root, full):
                report.skipped_symlinks.append(rel)
                continue
            if excluded(rel, fn):
                report.skipped_excluded.append(rel)
                continue
            if is_sensitive_file(fn):
                report.skipped_sensitive.append(rel)
                continue
            if extensions is not None and os.path.splitext(fn)[1].lower() not in extensions:
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > limits.max_file_bytes:
                report.skipped_large.append(rel)
                continue
            if report.files_read >= limits.max_files or report.bytes_read + size > limits.max_total_bytes:
                report.truncated = True
                return
            try:
                with open(full, "rb") as fh:
                    raw = fh.read(limits.max_file_bytes + 1)
            except OSError:
                continue
            if b"\x00" in raw[:8192]:
                report.skipped_binary.append(rel)
                continue
            report.files_read += 1
            report.bytes_read += len(raw)
            yield rel, raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- masking

def mask_value(value: str) -> str:
    """Keep the first 2 and last 2 characters (upstream pdpl-audit rule); never fewer than 4 masked."""
    v = value.strip()
    if len(v) <= 8:
        return "•" * max(len(v), 4)
    return v[:2] + "•" * (len(v) - 4) + v[-2:]


# Patterns masked in any free text that leaves the scanner (snippets, errors).
_SECRET_TEXT_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\b(?:sk|rk|pk)-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
    re.compile(r"(?i)((?:password|passwd|secret|api_key|apikey|access_token|token)\s*[=:]\s*[\"'])([^\"']{4,})([\"'])"),
]
_PII_TEXT_PATTERNS = [
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),            # IBAN-like
    re.compile(r"(?<![\w])\+?\d[\d \-]{7,}\d(?![\w])"),          # long digit runs: phones, IDs, cards
    re.compile(r"\b\d{17}[\dXx]\b"),                             # CN resident ID shape
    re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),       # IPv4 addresses
]


def mask_text(text: str) -> str:
    """Mask secrets and personal-data-like values in arbitrary text."""
    if not text:
        return text
    out = text
    for rx in _SECRET_TEXT_PATTERNS:
        def _sub(m):
            if m.lastindex and m.lastindex >= 3:
                return m.group(1) + mask_value(m.group(2)) + m.group(3)
            return mask_value(m.group(0))
        out = rx.sub(_sub, out)
    for rx in _PII_TEXT_PATTERNS:
        out = rx.sub(lambda m: mask_value(m.group(0)), out)
    return out


def safe_snippet(line: str, limit: int = 160) -> str:
    s = mask_text(line.strip())
    return s if len(s) <= limit else s[: limit - 1] + "…"
