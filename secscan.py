#!/usr/bin/env python3
"""secscan — a fast, dependency-free security pre-flight for AI coding agents.

Scans a file or directory for the mistakes AI agents (and humans) ship most:
hardcoded secrets, dangerous calls (eval/exec/shell), SQL injection patterns,
unsafe deserialization, and weak crypto. Standard library only — no install.

Usage:
    python secscan.py [PATH] [--json] [--min-severity low|medium|high] [--quiet]

Exit code is non-zero when findings at/above the threshold are present, so it
drops straight into CI or an agent's pre-commit step.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}

# (id, severity, compiled regex, human message)
RULES = [
    ("aws-access-key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "Hardcoded AWS access key id"),
    ("private-key", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
     "Private key committed in source"),
    ("github-token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
     "GitHub token"),
    ("slack-token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     "Slack token"),
    ("google-api-key", "high", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
     "Google API key"),
    ("openai-key", "high", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
     "OpenAI-style secret key"),
    ("generic-secret", "medium",
     re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
     "Hardcoded credential assigned to a literal string"),
    ("eval-exec", "high", re.compile(r"(?<![\w.])(?:eval|exec)\s*\("),
     "Use of eval()/exec() — arbitrary code execution risk"),
    ("os-system", "high", re.compile(r"\bos\.system\s*\("),
     "os.system() — shell command execution"),
    ("shell-true", "high", re.compile(r"shell\s*=\s*True"),
     "subprocess with shell=True — command injection risk"),
    ("pickle-loads", "medium", re.compile(r"\bpickle\.loads?\s*\("),
     "Unsafe deserialization with pickle"),
    ("yaml-load", "medium", re.compile(r"\byaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)"),
     "yaml.load() without SafeLoader"),
    ("sql-fstring", "high",
     re.compile(r"(?i)(?:execute|executemany|cursor\.execute)\s*\(\s*f['\"]"),
     "SQL built with an f-string — likely SQL injection"),
    ("sql-concat", "medium",
     re.compile(r"(?i)(?:select|insert|update|delete)\b.*['\"]\s*\+\s*\w"),
     "SQL string concatenated with a variable — possible injection"),
    ("weak-hash", "low", re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
     "Weak hash (md5/sha1) — avoid for passwords/signatures"),
    ("insecure-random", "low", re.compile(r"\brandom\.(?:random|randint|choice)\s*\("),
     "Using `random` for security values — use `secrets` instead"),
    ("http-url", "low", re.compile(r"http://(?!localhost|127\.0\.0\.1)[A-Za-z0-9.-]+"),
     "Plain-text http:// URL — prefer https://"),
]

TEXT_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".php", ".java",
            ".sh", ".bash", ".yml", ".yaml", ".env", ".cfg", ".ini", ".toml",
            ".json", ".txt", ".md", ".tf", ".sql", ".c", ".cpp", ".cs", ".rs"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist",
             "build", ".mypy_cache", ".pytest_cache", "vendor", ".idea"}


def iter_files(path):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            ext = os.path.splitext(f)[1].lower()
            if ext in TEXT_EXT or f in (".env", "Dockerfile"):
                yield os.path.join(root, f)


def scan_text(path, text):
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue  # skip minified blobs
        low = line.lower()
        if "secscan:ignore" in low or "nosec" in low:
            continue
        for rid, sev, rx, msg in RULES:
            if rx.search(line):
                out.append({
                    "file": path, "line": lineno, "rule": rid,
                    "severity": sev, "message": msg,
                    "snippet": line.strip()[:160],
                })
    return out


def scan(path):
    findings = []
    for fp in iter_files(path):
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                findings.extend(scan_text(fp, fh.read()))
        except (OSError, UnicodeError):
            continue
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fast security pre-flight scanner (stdlib only).")
    ap.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: .)")
    ap.add_argument("--json", action="store_true", help="Emit findings as JSON")
    ap.add_argument("--min-severity", choices=["low", "medium", "high"], default="low",
                    help="Only report findings at or above this severity")
    ap.add_argument("--quiet", action="store_true", help="No output, just the exit code")
    args = ap.parse_args(argv)

    threshold = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in scan(args.path) if SEVERITY_ORDER[f["severity"]] >= threshold]
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))

    if args.json:
        if not args.quiet:
            print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    elif not args.quiet:
        if not findings:
            print("secscan: ✓ no issues found")
        else:
            icon = {"high": "🔴", "medium": "🟠", "low": "🟡"}
            by_sev = {"high": 0, "medium": 0, "low": 0}
            for f in findings:
                by_sev[f["severity"]] += 1
                print(f"{icon[f['severity']]} {f['severity'].upper():6} {f['file']}:{f['line']}  "
                      f"[{f['rule']}] {f['message']}")
                print(f"        {f['snippet']}")
            print(f"\nsecscan: {len(findings)} issue(s) — "
                  f"{by_sev['high']} high, {by_sev['medium']} medium, {by_sev['low']} low")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
