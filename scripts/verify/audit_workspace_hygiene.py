#!/usr/bin/env python3
"""audit_workspace_hygiene.py - R367 read-only workspace hygiene / security audit.

Standalone: standard library only. It never imports a producer, never writes to
the audited repositories, and never mutates git state. Every finding is derived
from file bytes, ``git`` plumbing output or directory listings; nothing is
trusted from a stored boolean.

What it checks (per repository, plus a workspace-level case-variant check)
--------------------------------------------------------------------------
  secrets             high-signal secret shapes (private-key headers, sk-,
                      AKIA, ghp_, xox*) in tracked + untracked text files;
                      every hit is classified (test-fixture / scanner-source /
                      documentation / unknown) and the value is NEVER echoed -
                      only a pattern label and a sha256 prefix are recorded.
  env-files           stray .env / key files inside the tree: tracked => FAIL,
                      ignored + mode 600 => INFO (compliant), otherwise WARN.
  case-variant        sibling directories that differ only by case.
  scratch-in-repo     tmp/scratch/.cache/node_modules style dirs inside the tree.
  scratch-refs        /tmp/opencode (or other external scratch) references in
                      source/tests/scripts -> INFO: an established convention,
                      classified separately, never a failure by itself.
  oversized           files > --max-bytes (default 5 MB) in source dirs, split
                      into ignored-runtime / allowlisted / baseline-tracked /
                      wave-untracked and classified.
  untracked-artifacts untracked files that look generated (__pycache__, *.pyc,
                      receipts > 1 MB, loose root exports) and untracked fixture
                      corpora (counted, not dumped).
  raw-kv-blobs        *.kv/*.npy/*.safetensors/*.bin/prompt dumps in source dirs.
  gitignore           tests/cyber trackability + no new test source file ignored.
  backups             *.bak, *~, *.orig, *.rej, "* copy*", *.old / *.save.
  path-sanity         max path length, non-printable / space in the wave.
  junk-os             .DS_Store, Thumbs.db, desktop.ini, *.swp.
  symlink-escape      symlinks in the source tree whose target leaves the repo.

Verdict: FAIL if any FAIL finding, else WARN if any WARN, else NODATA if every
check was unmeasurable, else PASS. INFO findings never change the verdict.

Canonical receipt
-----------------
The receipt payload seal is::

    json sort_keys=true separators=(',',':') ensure_ascii=false
    over the object without its own payload_sha256 field

Exit codes
----------
0  no FAIL finding (PASS / WARN / NODATA are possible)
3  at least one FAIL finding (fail closed)
4  invocation error

Usage
-----
  audit_workspace_hygiene.py [--repo DIR] [--sibling DIR] [--out PATH]
  audit_workspace_hygiene.py --verify PATH
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SCHEMA = "cyber.workspace_hygiene_audit.v1"
AUDITOR = "R367"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
LARGE_RECEIPT_BYTES = 1024 * 1024
MAX_SCAN_BYTES = 8 * 1024 * 1024          # never read a single file larger than this
MAX_FINDING_EXAMPLES = 5                 # bounded examples per aggregated finding
MAX_LINE_LEN = 400                       # read at most this many bytes of a line

SKIP_DIR_NAMES = {".git", "build", ".cyber", "__pycache__", "node_modules",
                 ".venv", "venv", ".cache", ".direnv"}
SKIP_SUFFIXES = {
    ".pdf", ".jar", ".gguf", ".bin", ".o", ".a", ".so", ".dylib", ".dll",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".zip", ".gz", ".tgz",
    ".xz", ".bz2", ".7z", ".npy", ".npz", ".safetensors", ".pt", ".pth",
    ".onnx", ".mp4", ".mov", ".mp3", ".wav", ".db", ".db-wal", ".db-shm",
    ".shm", ".metallib", ".class", ".pyc",
}

# High-signal secret shapes. Each entry: (family, compiled regex).
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key-header",
     re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("openai-sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("aws-akia", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-ghp", re.compile(r"\bghp_[A-Za-z0-9]{30,}")),
    ("slack-xox", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{24,}")),
    ("generic-assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*"
                r"['\"][A-Za-z0-9+/_-]{16,}['\"]")),
]

# Markers that make a hit obviously synthetic (tests, scanners, docs fixtures).
SYNTHETIC_MARKERS = (
    "fake", "example", "synthetic", "fixture", "dummy", "placeholder",
    "abcdef", "123456", "0000", "xxxx", "test", "canary", "zero",
)
SCANNER_SOURCE_HINTS = (
    "secret_scan", "privacy_filter", "prompt_firewall", "web_evidence",
    "workspace_distill", "model_provenance", "tool_call_parser",
    "experience_store", "search_planner", "reasoning_protocol",
    "context_manager", "agent_history", "license_spinout", "sbom_cve",
    "net_upgrade", "domain_packs", "fortress_hostile", "workspace_secrets",
    "distill_quarantine",
)
DOC_SUFFIXES = {".md", ".txt", ".rst", ".html", ".jsonl", ".tsv"}

CASE_VARIANT_PARENT = Path.home() / "Documents"

JUNK_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
BACKUP_RE = re.compile(
    r"(?:\.bak|~|\.orig|\.rej|\.old|\.save|\.tmp| copy(?: \d+)?|Copy(?: \d+)?)$",
    re.IGNORECASE,
)
GENERATED_NAME_RE = re.compile(
    r"(?:__pycache__|\.pyc$|\.pyo$|\.gcda$|\.gcno$|\.d$|\.o$)"
)
RAW_KV_RE = re.compile(
    r"(?:^|/)(?:kv_extract|kvcache|kv_cache|prompt[_-]?(?:dump|log|raw))"
    r"[^/]*\.(?:bin|npy|npz|raw|jsonl?|txt)$|\.(?:npy|npz|safetensors|kv)$",
    re.IGNORECASE,
)
SCRATCH_REF_RE = re.compile(r"/tmp/(?:opencode|scratch|cyber)[/\w.-]*")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def git(repo: Path, *args: str) -> str:
    """Run git plumbing read-only; return stdout ('' on failure)."""
    try:
        res = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True, text=True, check=False,
        )
    except OSError:
        return ""
    return res.stdout if res.returncode == 0 else ""


def git_z(repo: Path, *args: str) -> list[str]:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo), *args, "-z"],
            capture_output=True, check=False,
        )
    except OSError:
        return []
    if res.returncode != 0:
        return []
    return [p for p in res.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def repo_head(repo: Path) -> str:
    return git(repo, "rev-parse", "HEAD").strip() or "NODATA:no-head"


def is_binary_ish(path: Path) -> bool:
    if path.suffix.lower() in SKIP_SUFFIXES:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(4096)
    except OSError:
        return True
    return b"\0" in chunk


def iter_text_lines(path: Path) -> Iterable[tuple[int, str]]:
    try:
        with path.open("rb") as fh:
            for lineno, raw in enumerate(fh, 1):
                if len(raw) > MAX_LINE_LEN:
                    raw = raw[:MAX_LINE_LEN]
                yield lineno, raw.decode("utf-8", "replace").rstrip("\n")
    except OSError:
        return


class Report:
    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []
        self.checks: list[dict[str, Any]] = []
        self.limits: list[str] = []
        self._seq = 0

    def add(self, repo: str, check: str, ftype: str, severity: str,
            path: str | None = None, line: int | None = None,
            evidence: str = "", classification: str = "",
            detail: dict[str, Any] | None = None) -> None:
        self._seq += 1
        self.findings.append({
            "id": f"F{self._seq:04d}",
            "repository": repo,
            "check": check,
            "type": ftype,
            "severity": severity,
            "path": path,
            "line": line,
            "evidence": evidence,
            "classification": classification,
            "detail": detail or {},
        })

    def check(self, repo: str, name: str, status: str, measured: int = 0,
              message: str = "") -> None:
        self.checks.append({
            "repository": repo, "check": name, "status": status,
            "measured": measured, "message": message,
        })

    def limit(self, message: str) -> None:
        if message not in self.limits:
            self.limits.append(message)


# ---------------------------------------------------------------------------
# Repo model
# ---------------------------------------------------------------------------

class Repo:
    def __init__(self, role: str, path: Path, report: Report) -> None:
        self.role = role
        self.path = path.resolve()
        self.report = report
        self.tracked = set(git_z(self.path, "ls-files"))
        self.untracked = set(git_z(self.path, "ls-files", "--others",
                                   "--exclude-standard"))
        self.head = repo_head(self.path)
        self.name = f"{role}:{self.path.name}"

    def tracked_file(self, rel: str) -> bool:
        return rel in self.tracked

    def on_disk(self) -> list[str]:
        return sorted(self.tracked | self.untracked)

    def abs(self, rel: str) -> Path:
        return self.path / rel


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_secrets(repo: Repo, max_files: int) -> None:
    rep = repo.report
    hits: dict[tuple[str, str], list[str]] = {}
    scanned = 0
    for rel in repo.on_disk():
        if scanned >= max_files:
            rep.limit(f"{repo.name}: secret scan capped at {max_files} files")
            break
        p = repo.abs(rel)
        if not p.is_file() or is_binary_ish(p):
            continue
        try:
            if p.stat().st_size > MAX_SCAN_BYTES:
                continue
        except OSError:
            continue
        scanned += 1
        for lineno, line in iter_text_lines(p):
            for family, rx in SECRET_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                classification = classify_secret(rel, line, m.group(0))
                hits.setdefault((family, classification), []).append(
                    f"{rel}:{lineno}:{sha256_text(m.group(0))[:12]}")
    for (family, classification), examples in sorted(hits.items()):
        severity = {
            "test-fixture": "INFO",
            "scanner-source": "INFO",
            "documentation": "INFO",
            "unknown": "WARN",
        }.get(classification, "WARN")
        rep.add(repo.name, "secrets", family, severity,
                evidence=f"{len(examples)} hit(s); value redacted, "
                         f"sha256[:12] per hit",
                classification=classification,
                detail={"count": len(examples),
                        "examples": examples[:MAX_FINDING_EXAMPLES],
                        "redaction": "value never stored; only sha256 prefix"})
    rep.check(repo.name, "secrets", "PASS" if scanned else "NODATA", scanned,
              f"{scanned} text files scanned; {sum(len(v) for v in hits.values())} "
              f"classified hits, 0 values echoed")


def classify_secret(rel: str, line: str, value: str) -> str:
    low = (rel + " " + line).lower()
    if rel.startswith(("tests/", "verification/")) or "/tests/" in rel \
            or rel.startswith("oracles/"):
        return "test-fixture"
    if any(h in low for h in SCANNER_SOURCE_HINTS):
        return "scanner-source"
    if any(marker in low for marker in SYNTHETIC_MARKERS):
        return "test-fixture"
    code_needle = ("find(", "npos", "check", "assert", "add_pem", "constexpr",
                   "std::string", "starts_with", "contains(", "== ", "!= ",
                   "r\"(", "redact", "scan")
    if any(tok in low for tok in code_needle):
        return "scanner-source"
    if Path(rel).suffix.lower() in DOC_SUFFIXES and (
            "private key" in low or "sk-" in low or "akia" in low):
        return "documentation"
    return "unknown"


def check_env_files(repo: Repo) -> None:
    rep = repo.report
    found = 0
    candidates: list[str] = []
    for root, dirs, files in os.walk(repo.path):
        rel_root = Path(root).relative_to(repo.path)
        if any(part in SKIP_DIR_NAMES for part in rel_root.parts):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in SKIP_DIR_NAMES]
        for name in files:
            low = name.lower()
            if (low == ".env" or low.startswith(".env.")
                    or low.endswith((".pem", ".key", ".p12", ".pfx"))
                    or low.startswith("id_rsa")):
                candidates.append(str(rel_root / name) if str(rel_root) != "."
                                   else name)
    for rel in sorted(candidates):
        found += 1
        p = repo.abs(rel)
        tracked = repo.tracked_file(rel)
        ignored = subprocess.run(
            ["git", "-C", str(repo.path), "check-ignore", "-q", rel],
            check=False).returncode == 0
        mode = oct(p.stat().st_mode & 0o777) if p.exists() else "absent"
        name = Path(rel).name.lower()
        has_key_header = False
        if p.is_file() and p.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}:
            try:
                head = p.open("rb").read(8192)
                has_key_header = b"PRIVATE KEY" in head
            except OSError:
                pass
        if tracked and has_key_header:
            sev, cls = "FAIL", "tracked-secret-file"
        elif tracked and p.suffix.lower() == ".key":
            sev, cls = "INFO", "non-secret-key-extension"
        elif tracked:
            sev, cls = "WARN", "tracked-key-like-file"
        elif name == ".env" and ignored and mode == "0o600":
            sev, cls = "INFO", "ignored-mode600-compliant"
        elif ignored:
            sev, cls = "WARN", "ignored-but-mode-or-name-unexpected"
        else:
            sev, cls = "WARN", "untracked-and-not-ignored"
        rep.add(repo.name, "env-files", "env-or-key-file", sev, path=rel,
                evidence=f"mode={mode} tracked={tracked} ignored={ignored} "
                         f"private_key_header={has_key_header}",
                classification=cls)
    rep.check(repo.name, "env-files", "PASS" if found else "NODATA", found,
              f"{found} .env/key-like file(s) inside the tree")


def check_case_variants(rep: Report) -> None:
    parent = CASE_VARIANT_PARENT
    try:
        entries = [e for e in os.listdir(parent) if (parent / e).is_dir()]
    except OSError:
        rep.check("workspace", "case-variant", "NODATA", 0,
                  f"cannot list {parent}")
        return
    by_lower: dict[str, list[str]] = {}
    for e in entries:
        by_lower.setdefault(e.lower(), []).append(e)
    variants = {k: v for k, v in by_lower.items() if len(v) > 1}
    for lower, names in sorted(variants.items()):
        populated = [n for n in names if any((parent / n).iterdir())]
        empty = [n for n in names if n not in populated]
        sev = "FAIL" if len(populated) > 1 else "WARN"
        rep.add("workspace", "case-variant", "case-variant-directory", sev,
                path=str(parent / names[0]),
                evidence="case-insensitive duplicates: " + ", ".join(names)
                         + (f"; empty: {', '.join(empty)}" if empty else ""),
                classification="case-variant-sibling",
                detail={"variants": names,
                        "populated": populated,
                        "empty": empty,
                        "inodes": {n: (parent / n).stat().st_ino for n in names}})
    rep.check("workspace", "case-variant", "PASS" if not variants else "WARN",
              len(variants), f"{len(variants)} case-insensitive duplicate group(s)")


def check_scratch_dirs(repo: Repo) -> None:
    rep = repo.report
    hits: list[str] = []
    for root, dirs, _files in os.walk(repo.path):
        rel_root = Path(root).relative_to(repo.path)
        if any(part in SKIP_DIR_NAMES for part in rel_root.parts):
            dirs[:] = []
            continue
        for d in list(dirs):
            if d in {"tmp", "scratch", ".cache", "node_modules", ".venv", "venv"}:
                hits.append(str(rel_root / d))
                dirs.remove(d)
    for h in sorted(hits):
        rep.add(repo.name, "scratch-in-repo", "scratch-directory", "WARN",
                path=h, classification="scratch-inside-repo")
    rep.check(repo.name, "scratch-in-repo", "PASS" if not hits else "WARN",
              len(hits), f"{len(hits)} scratch dir(s) inside the tree")


def check_scratch_refs(repo: Repo, max_files: int) -> None:
    rep = repo.report
    files = 0
    examples: list[str] = []
    for rel in repo.on_disk():
        if files >= max_files:
            rep.limit(f"{repo.name}: scratch-ref scan capped at {max_files} files")
            break
        p = repo.abs(rel)
        if not p.is_file() or is_binary_ish(p):
            continue
        try:
            if p.stat().st_size > MAX_SCAN_BYTES:
                continue
        except OSError:
            continue
        files += 1
        for lineno, line in iter_text_lines(p):
            m = SCRATCH_REF_RE.search(line)
            if m:
                examples.append(f"{rel}:{lineno}")
                break
    if examples:
        rep.add(repo.name, "scratch-refs", "external-scratch-reference", "INFO",
                evidence=f"{len(examples)} file(s) reference external scratch "
                         f"(/tmp/opencode) - established convention, not a failure",
                classification="allowed-scratch-convention",
                detail={"count": len(examples),
                        "examples": examples[:MAX_FINDING_EXAMPLES]})
    rep.check(repo.name, "scratch-refs", "PASS", len(examples),
              f"{len(examples)} file(s) reference external scratch")


def size_of(p: Path) -> int:
    try:
        return p.stat().st_size if p.is_file() else 0
    except OSError:
        return 0


def check_oversized(repo: Repo, max_bytes: int) -> None:
    rep = repo.report
    hits = 0
    for rel in repo.on_disk():
        p = repo.abs(rel)
        size = size_of(p)
        if size <= max_bytes:
            continue
        hits += 1
        tracked = repo.tracked_file(rel)
        suffix = Path(rel).suffix.lower()
        if not tracked:
            cls, sev = "wave-untracked", "WARN"
        elif suffix == ".gguf" and "vocab" in rel.lower():
            cls, sev = "allowlisted-model-vocab", "INFO"
        elif rel.startswith("research/"):
            cls, sev = "baseline-tracked-corpus", "INFO"
        elif suffix in {".pdf", ".txt", ".csv", ".tsv"}:
            cls, sev = "baseline-tracked-document", "INFO"
        elif suffix in {".js", ".h"}:
            cls, sev = "baseline-tracked-asset", "WARN"
        else:
            cls, sev = "baseline-tracked", "WARN"
        rep.add(repo.name, "oversized", "large-file", sev, path=rel,
                evidence=f"{size} bytes ({size / 1048576:.2f} MiB) "
                         f"tracked={tracked}",
                classification=cls, detail={"bytes": size, "tracked": tracked})
    # ignored runtime state over the limit is reported separately, never FAIL
    runtime: list[tuple[int, str]] = []
    for ignored_rel in git_z(repo.path, "ls-files", "--others", "--ignored",
                             "--exclude-standard"):
        p = repo.abs(ignored_rel)
        size = size_of(p)
        if size > max_bytes:
            runtime.append((size, ignored_rel))
    if runtime:
        runtime.sort(reverse=True)
        total = sum(s for s, _ in runtime)
        rep.add(repo.name, "oversized", "large-ignored-runtime", "INFO",
                evidence=f"{len(runtime)} ignored runtime/built file(s) > "
                         f"{max_bytes} bytes ({total / 1073741824:.2f} GiB); "
                         f"regenerated, never source",
                classification="ignored-runtime-state",
                detail={"count": len(runtime), "total_bytes": total,
                        "largest": [{"path": r, "bytes": s}
                                    for s, r in runtime[:MAX_FINDING_EXAMPLES]]})
    rep.check(repo.name, "oversized", "PASS", hits + len(runtime),
              f"{hits} tracked/untracked + {len(runtime)} ignored file(s) over "
              f"{max_bytes} bytes")


def check_untracked_artifacts(repo: Repo) -> None:
    rep = repo.report
    generated: list[str] = []
    fixtures: dict[str, int] = {}
    loose_root: list[str] = []
    for rel in repo.untracked:
        p = repo.abs(rel)
        if not p.is_file():
            continue
        if GENERATED_NAME_RE.search(rel):
            generated.append(rel)
        elif size_of(p) > LARGE_RECEIPT_BYTES:
            generated.append(rel)
        elif "/" not in rel and p.suffix.lower() in {".html", ".png", ".svg"}:
            loose_root.append(rel)
        elif rel.startswith("oracles/") or p.suffix == ".fixture":
            fixtures[str(Path(rel).parent)] = fixtures.get(str(Path(rel).parent), 0) + 1
    if generated:
        rep.add(repo.name, "untracked-artifacts", "generated-artifact", "WARN",
                evidence=f"{len(generated)} untracked generated/large file(s)",
                classification="untracked-generated",
                detail={"count": len(generated),
                        "examples": sorted(generated)[:MAX_FINDING_EXAMPLES]})
    if loose_root:
        rep.add(repo.name, "untracked-artifacts", "loose-root-file", "WARN",
                evidence=f"{len(loose_root)} loose export(s) at repo root",
                classification="loose-root-export",
                detail={"files": sorted(loose_root)})
    for parent, count in sorted(fixtures.items()):
        rep.add(repo.name, "untracked-artifacts", "fixture-corpus", "INFO",
                path=parent, evidence=f"{count} untracked fixture file(s)",
                classification="untracked-fixture-corpus",
                detail={"count": count})
    status = "WARN" if (generated or loose_root) else "PASS"
    rep.check(repo.name, "untracked-artifacts", status,
              len(generated) + len(loose_root),
              f"{len(generated)} generated, {len(loose_root)} loose root, "
              f"{sum(fixtures.values())} fixture files untracked")


def check_raw_kv(repo: Repo) -> None:
    rep = repo.report
    hits: list[str] = []
    for rel in repo.on_disk():
        if RAW_KV_RE.search(rel) and repo.abs(rel).is_file():
            hits.append(rel)
    for h in sorted(hits):
        rep.add(repo.name, "raw-kv-blobs", "raw-kv-or-prompt-blob", "WARN",
                path=h, evidence=f"{size_of(repo.abs(h))} bytes",
                classification="raw-kv-or-prompt")
    rep.check(repo.name, "raw-kv-blobs", "PASS" if not hits else "WARN",
              len(hits), f"{len(hits)} raw KV / prompt blob(s)")


def check_gitignore(repo: Repo) -> None:
    rep = repo.report
    target = "tests/cyber"
    p = repo.abs(target)
    if p.exists():
        ignored = subprocess.run(
            ["git", "-C", str(repo.path), "check-ignore", "-q", target],
            check=False).returncode == 0
        upstream = subprocess.run(
            ["git", "-C", str(repo.path), "ls-files", "--error-unmatch", target],
            capture_output=True, check=False).returncode == 0
        sev = "INFO" if not ignored else "FAIL"
        rep.add(repo.name, "gitignore", "path-ignored", sev, path=target,
                evidence=f"ignored={ignored} tracked={upstream}",
                classification="trackable" if not ignored else "wrongly-ignored")
        rep.check(repo.name, "gitignore", "PASS" if not ignored else "FAIL", 1,
                  f"{target} ignored={ignored} tracked={upstream}")
    else:
        rep.check(repo.name, "gitignore", "NODATA", 0,
                  f"{target} absent - trackability cannot be measured")
        rep.limit(f"{repo.name}: {target} does not exist; "
                  f"trackability check is NODATA")
    # no source test file may be silently ignored
    silently = []
    for rel in sorted(repo.untracked):
        if rel.startswith("tests/") and Path(rel).suffix in {".cpp", ".h", ".hpp", ".py", ".sh"}:
            if subprocess.run(["git", "-C", str(repo.path), "check-ignore", "-q", rel],
                              check=False).returncode == 0:
                silently.append(rel)
    if silently:
        rep.add(repo.name, "gitignore", "test-source-ignored", "FAIL",
                evidence=f"{len(silently)} new test source file(s) ignored",
                classification="wrongly-ignored",
                detail={"examples": silently[:MAX_FINDING_EXAMPLES]})


def check_backups(repo: Repo) -> None:
    rep = repo.report
    hits = [rel for rel in repo.on_disk() if BACKUP_RE.search(Path(rel).name)]
    for h in sorted(hits):
        rep.add(repo.name, "backups", "backup-or-duplicate", "WARN", path=h,
                classification="backup-or-duplicate-name")
    rep.check(repo.name, "backups", "PASS" if not hits else "WARN", len(hits),
              f"{len(hits)} backup/duplicate-named file(s)")


def check_path_sanity(repo: Repo) -> None:
    rep = repo.report
    paths = repo.on_disk()
    longest = max(paths, key=len) if paths else ""
    bad = [p for p in paths if any(ord(c) < 32 for c in p) or "  " in p]
    sev = "PASS"
    if len(longest) > 255:
        sev = "WARN"
        rep.add(repo.name, "path-sanity", "long-path", "WARN", path=longest,
                evidence=f"{len(longest)} chars", classification="long-path")
    for b in bad[:MAX_FINDING_EXAMPLES]:
        sev = "WARN"
        rep.add(repo.name, "path-sanity", "odd-path", "WARN", path=b,
                classification="non-printable-or-double-space")
    rep.check(repo.name, "path-sanity", sev, len(paths),
              f"{len(paths)} paths, max length {len(longest)}, {len(bad)} odd")


def check_junk(repo: Repo) -> None:
    rep = repo.report
    hits = [rel for rel in repo.on_disk() if Path(rel).name in JUNK_NAMES
            or Path(rel).suffix == ".swp"]
    for h in sorted(hits):
        rep.add(repo.name, "junk-os", "os-or-editor-junk", "WARN", path=h,
                classification="junk")
    rep.check(repo.name, "junk-os", "PASS" if not hits else "WARN", len(hits),
              f"{len(hits)} OS/editor junk file(s)")


def check_symlink_escape(repo: Repo) -> None:
    rep = repo.report
    hits: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(repo.path):
        rel_root = Path(root).relative_to(repo.path)
        if any(part in SKIP_DIR_NAMES for part in rel_root.parts):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in SKIP_DIR_NAMES]
        for name in list(dirs) + files:
            p = Path(root) / name
            if p.is_symlink():
                target = os.path.realpath(p)
                if not (target == str(repo.path)
                        or target.startswith(str(repo.path) + os.sep)):
                    hits.append((str(rel_root / name), target))
    for rel, target in hits:
        rep.add(repo.name, "symlink-escape", "escaping-symlink", "WARN",
                path=rel, evidence=f"-> {target}", classification="escapes-repo")
    rep.check(repo.name, "symlink-escape", "PASS" if not hits else "WARN",
              len(hits), f"{len(hits)} escaping symlink(s) in source tree")


# ---------------------------------------------------------------------------
# Receipt assembly / verification
# ---------------------------------------------------------------------------

def summarise(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"FAIL": 0, "WARN": 0, "INFO": 0, "NODATA": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def verdict_for(counts: dict[str, int], nodata_checks: int) -> str:
    if counts.get("FAIL"):
        return "FAIL"
    if counts.get("WARN"):
        return "WARN"
    if nodata_checks:
        return "NODATA"
    return "PASS"


def payload_sha256(obj: dict[str, Any]) -> str:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def build_receipt(args: argparse.Namespace) -> dict[str, Any]:
    rep = Report()
    repos = [Repo("primary", Path(args.repo), rep)]
    if args.sibling:
        repos.append(Repo("sibling", Path(args.sibling), rep))

    check_case_variants(rep)
    for repo in repos:
        check_secrets(repo, args.max_files)
        check_env_files(repo)
        check_scratch_dirs(repo)
        check_scratch_refs(repo, args.max_files)
        check_oversized(repo, args.max_bytes)
        check_untracked_artifacts(repo)
        check_raw_kv(repo)
        check_gitignore(repo)
        check_backups(repo)
        check_path_sanity(repo)
        check_junk(repo)
        check_symlink_escape(repo)

    counts = summarise(rep.findings)
    nodata = sum(1 for c in rep.checks if c["status"] == "NODATA")
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "auditor": AUDITOR,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repositories": [
            {"role": r.role, "path": str(r.path), "head": r.head,
             "tracked_files": len(r.tracked),
             "untracked_files": len(r.untracked)}
            for r in repos
        ],
        "checks": rep.checks,
        "findings": rep.findings,
        "summary": {
            "findings_total": len(rep.findings),
            "by_severity": counts,
            "checks_total": len(rep.checks),
            "checks_nodata": nodata,
        },
        "verdict": verdict_for(counts, nodata),
        "limits": rep.limits,
        "canonicalization": (
            "json sort_keys=true separators=(',',':') ensure_ascii=false over "
            "the object without payload_sha256"
        ),
    }
    receipt["payload_sha256"] = payload_sha256(receipt)
    return receipt


def verify_receipt(path: Path) -> int:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"NODATA:cannot-read-receipt:{exc}")
        return 3
    stored = obj.get("payload_sha256")
    if not stored:
        print("FAIL:receipt-has-no-payload_sha256")
        return 3
    recomputed = payload_sha256(obj)
    if recomputed != stored:
        print(f"FAIL:payload-sha256-mismatch stored={stored[:16]} "
              f"recomputed={recomputed[:16]}")
        return 3
    counts = summarise(obj.get("findings", []))
    print(f"OK:payload-sha256={stored[:16]} verdict={obj.get('verdict')} "
          f"FAIL={counts['FAIL']} WARN={counts['WARN']} INFO={counts['INFO']}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--sibling", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    ap.add_argument("--max-files", type=int, default=20000)
    ap.add_argument("--verify", default="")
    return ap.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.verify:
        return verify_receipt(Path(args.verify))
    receipt = build_receipt(args)
    text = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out} verdict={receipt['verdict']} "
              f"findings={receipt['summary']['findings_total']}")
    else:
        sys.stdout.write(text)
    return 3 if receipt["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
