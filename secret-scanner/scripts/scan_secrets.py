#!/usr/bin/env python3
"""Read-only secret and PII scanner for a user-specified directory.

Outputs a JSON report to stdout. Never prints a full matched secret: every
finding carries only a redacted snippet. Does not modify, move or delete any
source file. Standard library only; no network, no subprocess, no env access.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

VERSION = "1.0.0"

# Directories skipped by default. Key = name, value = reason.
DEFAULT_SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".idea",
    ".vscode", "dist", "build", "out", "target", ".next", ".cache",
    ".pytest_cache", ".mypy_cache", ".tox", "coverage", "vendor",
}

# Files whose whole content is a known secret store; report by name only,
# never read their bytes.
SECRET_FILENAME_PATTERNS = [
    re.compile(r"^\.env(\..+)?$", re.I),
    re.compile(r"^id_(rsa|dsa|ecdsa|ed25519)$", re.I),
    re.compile(r".*\.pem$", re.I),
    re.compile(r".*\.key$", re.I),
    re.compile(r"^credentials($|\.)", re.I),
    re.compile(r"^service[-_]?account.*\.json$", re.I),
]

# Patterns that mark a match as a placeholder / example / test value and
# therefore not a real secret. Applied to the matched value after extraction.
PLACEHOLDER_MARKERS = (
    "your_", "yourkey", "yourpassword", "example_key", "examplekey",
    "example_token", "examplesecret", "sample_key", "placeholder",
    "xxxxxxxx", "xxxxxx", "dummy", "fake", "testtest", "changeme", "change_me",
    "replace", "todo", "insert", "abcdefgh", "12345678", "deadbeef",
    "<", ">", "${", "{{", "%s", "***", "…", "0000000000", "1111111111",
)

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB; larger files are skipped and counted.
MAX_LINE_LEN = 2000
MAX_FINDINGS = 500
MAX_FILES = 20000

# Rule ids, severity, compiled regex, and a human label. The regex uses a
# capture group where a value needs placeholder filtering; group 1 is used.
Rule = tuple[str, str, re.Pattern[str], str]
RULES: list[Rule] = [
    ("AWS_ACCESS_KEY", "critical",
     re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "AWS access key id"),
    ("GITHUB_TOKEN", "critical",
     re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), "GitHub token"),
    ("OPENAI_KEY", "critical",
     re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b"), "OpenAI-style API key"),
    ("SLACK_TOKEN", "critical",
     re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), "Slack token"),
    ("GOOGLE_API_KEY", "high",
     re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), "Google API key"),
    ("STRIPE_KEY", "critical",
     re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b"), "Stripe key"),
    ("PRIVATE_KEY_BLOCK", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     "private key block"),
    ("JWT", "medium",
     re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
     "JSON Web Token"),
    ("GENERIC_SECRET_ASSIGN", "high",
     re.compile(
         r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
         r"client[_-]?secret|password|passwd|pwd|private[_-]?key|db[_-]?password)\b"
         r"\s*[:=]\s*['\"]?([^\s'\"`#,;}\)、，。：；]{6,120})['\"]?"
     ), "password/secret assignment"),
    ("BEARER_TOKEN", "medium",
     re.compile(r"(?i)\bAuthorization\s*[:=]\s*['\"]?Bearer\s+([A-Za-z0-9._~+/=-]{16,})"),
     "Bearer token"),
    ("DB_CONNECTION_STRING", "high",
     re.compile(
         r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
         r"[^\s:'\"]+:[^\s@'\"]+@[^\s'\"]+)"
     ), "database connection string with credentials"),
    ("CHINA_MOBILE", "medium",
     re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)"), "China mobile number"),
    ("CHINA_ID", "high",
     re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])"
                r"(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"), "China ID card number"),
    ("EMAIL", "low",
     re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"), "email address"),
    ("INTERNAL_IP", "low",
     re.compile(r"(?<!\d)((?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)"
                r"\.\d{1,3}\.\d{1,3})(?!\d)"), "private/internal IPv4"),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def redact(value: str) -> str:
    """Keep at most first 2 and last 2 chars, mask the middle."""
    value = value.strip()
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * min(8, len(value) - 4)}{value[-2:]}"


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(marker in low for marker in PLACEHOLDER_MARKERS):
        return True
    if re.fullmatch(r"[\s*_x#\-]+", low):
        return True
    return False


def is_binary_bytes(raw: bytes) -> bool:
    if b"\x00" in raw:
        return True
    sample = raw[:4096]
    if not sample:
        return False
    non_text = sum(b for b in sample if b < 9 or (13 < b < 32))
    return non_text / len(sample) > 0.10


def iter_files(root: Path, skip_dirs: set[str]) -> Iterator[tuple[Path, str | None]]:
    """Yield (path, error_or_None). Skips configured dirs and oversized files."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".git")]
        for name in sorted(filenames):
            if count >= MAX_FILES:
                yield root, f"__LIMIT__ exceeded {MAX_FILES} files"
                return
            count += 1
            path = Path(dirpath) / name
            yield path, None


def filename_secret(path: Path) -> str | None:
    for pattern in SECRET_FILENAME_PATTERNS:
        if pattern.search(path.name):
            return pattern.pattern
    return None


def scan_line(line: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rule_id, severity, pattern, label in RULES:
        for match in pattern.finditer(line):
            value = match.group(1) if pattern.groups else match.group(0)
            if is_placeholder(value):
                continue
            out.append({
                "rule": rule_id,
                "severity": severity,
                "type": label,
                "snippet": redact(value),
                "length": len(value),
            })
    return out


def scan(root: Path, skip_dirs: set[str]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []
    secret_files: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []
    files_scanned = 0
    hit_limit = False

    if not root.exists():
        return {"error": "directory does not exist", "target": str(root)}
    if not root.is_dir():
        return {"error": "target is not a directory", "target": str(root)}

    for path, err in iter_files(root, skip_dirs):
        if err == f"__LIMIT__ exceeded {MAX_FILES} files":
            errors.append({"path": str(root), "error": err})
            hit_limit = True
            break
        if err:
            errors.append({"path": str(path), "error": err})
            continue
        try:
            if path.is_symlink():
                continue
            size = path.stat().st_size
            fp = filename_secret(path)
            if fp:
                secret_files.append({
                    "path": str(path.relative_to(root)),
                    "reason": f"filename matches secret-store pattern {fp}",
                })
                continue
            if size > MAX_FILE_BYTES:
                skipped_files.append({
                    "path": str(path.relative_to(root)),
                    "reason": f"larger than {MAX_FILE_BYTES} bytes",
                })
                continue
            raw = path.read_bytes()
            if is_binary_bytes(raw):
                skipped_files.append({
                    "path": str(path.relative_to(root)), "reason": "binary content",
                })
                continue
            text = raw.decode("utf-8", errors="replace")
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": f"{type(exc).__name__}: {exc}"})
            continue

        files_scanned += 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > MAX_LINE_LEN:
                continue
            for hit in scan_line(line):
                findings.append({
                    **hit,
                    "path": str(path.relative_to(root)),
                    "line": lineno,
                })
                if len(findings) >= MAX_FINDINGS:
                    hit_limit = True
                    break
            if hit_limit:
                break
        if hit_limit:
            break

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["path"], f["line"], f["rule"]))
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1

    return {
        "version": VERSION,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "target": str(root),
        "files_scanned": files_scanned,
        "skipped_files": skipped_files[:100],
        "skipped_files_total": len(skipped_files),
        "secret_store_files": secret_files,
        "errors": errors[:100],
        "errors_total": len(errors),
        "hit_limit": hit_limit,
        "counts": counts,
        "findings": findings,
    }


def render_text(report: dict[str, Any]) -> str:
    if "error" in report:
        return f"SCAN FAILED: {report['error']} ({report.get('target', '')})"
    lines = [
        "SENSITIVE DATA SCAN REPORT",
        f"target: {report['target']}",
        f"scanned_at: {report['scanned_at']}",
        f"files_scanned: {report['files_scanned']}",
        f"counts: critical={report['counts']['critical']} "
        f"high={report['counts']['high']} medium={report['counts']['medium']} "
        f"low={report['counts']['low']}",
        "",
    ]
    if report["secret_store_files"]:
        lines.append("SECRET-STORE FILES (name reported, content not read):")
        for item in report["secret_store_files"]:
            lines.append(f"  - {item['path']}")
        lines.append("")
    lines.append("FINDINGS (values redacted):")
    if not report["findings"]:
        lines.append("  none")
    for f in report["findings"]:
        lines.append(
            f"  [{f['severity'].upper():8}] {f['type']} | {f['path']}:{f['line']} "
            f"| {f['rule']} | {f['snippet']}"
        )
    if report["skipped_files_total"]:
        lines.append("")
        lines.append(f"skipped_files: {report['skipped_files_total']} "
                     f"(binary, oversized, or unreadable)")
    if report["errors_total"]:
        lines.append(f"errors: {report['errors_total']}")
    if report["hit_limit"]:
        lines.append("NOTE: result limit reached; scan is partial.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only secret/PII scanner")
    parser.add_argument("target", help="directory to scan")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--output", help="optional file path for the report (write outside target)")
    parser.add_argument("--skip-dir", action="append", default=[],
                        help="additional directory name to skip (repeatable)")
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    skip_dirs = set(DEFAULT_SKIP_DIRS) | set(args.skip_dir)
    report = scan(target, skip_dirs)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) if args.json else render_text(report)

    if args.output:
        out = Path(args.output).expanduser().resolve()
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            print(f"report written to {out}")
        except OSError as exc:
            print(f"failed to write report: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    if "error" in report:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
