#!/usr/bin/env python3
"""secret-reaper — Zero-dependency secret & credential leak scanner.

Part of the Reaper Suite (github.com/720-AB).
Uses compiled vendor signatures, Shannon entropy analysis, and smart
placeholder filtering to catch leaked keys before they hit git history.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Iterator

VERSION = "1.0.0"

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".pytest_cache",
    ".mypy_cache",
    "coverage",
    ".terraform",
}

IGNORE_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".mp4",
    ".mp3",
    ".pyc",
    ".so",
    ".dylib",
    ".exe",
    ".lock",
    ".sqlite",
    ".db",
}

IGNORE_FILE_PATTERNS = (
    re.compile(r"\.env\.(example|sample|template|dist)$", re.IGNORECASE),
    re.compile(r"package-lock\.json$", re.IGNORECASE),
    re.compile(r"yarn\.lock$", re.IGNORECASE),
    re.compile(r"poetry\.lock$", re.IGNORECASE),
    re.compile(r"Cargo\.lock$", re.IGNORECASE),
)

INLINE_IGNORE_RE = re.compile(r"secret-reaper:\s*ignore", re.IGNORECASE)

PLACEHOLDER_WORDS = {
    "example",
    "placeholder",
    "changeme",
    "your_api_key",
    "your-api-key",
    "your_key",
    "your_token",
    "your_secret",
    "dummy",
    "fake",
    "sample",
    "test_key",
    "todo",
    "replace_me",
    "replaceme",
    "redacted",
    "insert_here",
    "none",
    "null",
    "undefined",
}

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)

# High-confidence provider/format signatures
SIGNATURES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    # (rule_id, severity, description, compiled_pattern)
    ("AWS_ACCESS_KEY", "CRITICAL", "AWS Access Key ID", re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b")),
    ("AWS_SECRET_KEY", "CRITICAL", "AWS Secret Access Key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?")),
    ("OPENAI_KEY", "CRITICAL", "OpenAI API Key", re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})\b")),
    ("ANTHROPIC_KEY", "CRITICAL", "Anthropic API Key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b")),
    ("GROQ_KEY", "HIGH", "Groq API Key", re.compile(r"\b(gsk_[A-Za-z0-9]{20,})\b")),
    ("GOOGLE_API_KEY", "HIGH", "Google / Gemini API Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("GITHUB_TOKEN", "CRITICAL", "GitHub Personal/Fine-Grained Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("STRIPE_LIVE_KEY", "CRITICAL", "Stripe Live Secret Key", re.compile(r"\b([sr]k_live_[0-9A-Za-z]{24,})\b")),
    ("SLACK_TOKEN", "HIGH", "Slack Bot/User Token", re.compile(r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)\b")),
    ("SENDGRID_KEY", "HIGH", "SendGrid API Key", re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b")),
    ("PRIVATE_KEY_BLOCK", "CRITICAL", "Embedded Private Key Header", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)")),
    ("DB_URI_CREDENTIALS", "HIGH", "Database URI with Inline Password", re.compile(r"\b((?:postgres|postgresql|mysql|mongodb|redis)(?:\+srv)?://[^:\s/@]+:[^@\s/]+@[^/\s]+)", re.IGNORECASE)),
    ("JWT_TOKEN", "MEDIUM", "Hardcoded JSON Web Token (JWT)", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
    ("DISCORD_WEBHOOK", "MEDIUM", "Discord Webhook URL", re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)")),
)

GENERIC_ASSIGN_RE = re.compile(
    r"""(?i)\b([a-z0-9_.-]*(?:api_?key|secret|token|password|passwd|auth_?key|private_?key|client_?secret))\b\s*[:=]\s*['"]([A-Za-z0-9/+=_.-]{16,})['"]"""
)

ANSI_RED = "\033[91m"
ANSI_YELLOW = "\033[93m"
ANSI_CYAN = "\033[96m"
ANSI_GREEN = "\033[92m"
ANSI_DIM = "\033[2m"
ANSI_BOLD = "\033[1m"
ANSI_RESET = "\033[0m"


@dataclasses.dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    description: str
    redacted_match: str
    entropy: float


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact(secret: str) -> str:
    """Mask the middle of a detected secret so logs never leak raw keys."""
    if len(secret) <= 8:
        return "*" * len(secret)
    if secret.startswith("-----BEGIN"):
        return secret[:22] + "...[REDACTED]"
    return f"{secret[:4]}...{secret[-4:]} (len={len(secret)})"


def is_placeholder(value: str) -> bool:
    """Filter out obvious dummy strings, env templates, and UUIDs."""
    low = value.lower().strip()
    if any(word in low for word in PLACEHOLDER_WORDS):
        return True
    if low.startswith("${") or low.startswith("$") or low.startswith("<"):
        return True
    if UUID_RE.match(low):
        return True
    # Repeated characters like "xxxxxxxxxxxx" or "000000000000"
    if len(set(low)) <= 4:
        return True
    return False


def is_binary_file(path: Path) -> bool:
    """Check the first 1KB for null bytes to skip binary files."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(1024)
        return b"\x00" in chunk
    except OSError:
        return True


def should_skip_file(path: Path) -> bool:
    if path.suffix.lower() in IGNORE_EXTS:
        return True
    name = path.name
    return any(pat.search(name) for pat in IGNORE_FILE_PATTERNS)


def iter_repo_files(root: Path, extra_ignores: set[str]) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d not in IGNORE_DIRS and d not in extra_ignores
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.name in extra_ignores or should_skip_file(fpath):
                continue
            if not is_binary_file(fpath):
                yield fpath


def scan_text_lines(
    label: str,
    lines: list[str],
    min_entropy: float,
) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if not line.strip() or INLINE_IGNORE_RE.search(line):
            continue

        matched_spans: list[tuple[int, int]] = []

        # 1. Signature-based scan
        for rule_id, severity, desc, pattern in SIGNATURES:
            for match in pattern.finditer(line):
                secret = match.group(1) if match.lastindex else match.group(0)
                if rule_id != "PRIVATE_KEY_BLOCK" and is_placeholder(secret):
                    continue
                matched_spans.append(match.span())
                findings.append(
                    Finding(
                        file=label,
                        line=idx,
                        rule_id=rule_id,
                        severity=severity,
                        description=desc,
                        redacted_match=redact(secret),
                        entropy=round(shannon_entropy(secret), 2),
                    )
                )

        # 2. High-entropy generic assignment scan
        for match in GENERIC_ASSIGN_RE.finditer(line):
            span = match.span()
            if any(not (span[1] <= s[0] or span[0] >= s[1]) for s in matched_spans):
                continue
            secret = match.group(2)
            if is_placeholder(secret):
                continue
            ent = shannon_entropy(secret)
            if ent >= min_entropy:
                findings.append(
                    Finding(
                        file=label,
                        line=idx,
                        rule_id="HIGH_ENTROPY_SECRET",
                        severity="MEDIUM",
                        description=f"High-entropy value assigned to '{match.group(1)}'",
                        redacted_match=redact(secret),
                        entropy=round(ent, 2),
                    )
                )
    return findings


def scan_staged_diff(root: Path, min_entropy: float) -> list[Finding]:
    """Scan only added lines in `git diff --cached` for pre-commit protection."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--cached", "-U0", "--no-color"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"secret-reaper: unable to inspect git staged diff ({exc})", file=sys.stderr)
        sys.exit(2)

    findings: list[Finding] = []
    current_file = "<staged>"
    current_line = 0
    hunk_re = re.compile(r"^\+([0-9]+)")

    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:]
            continue
        if raw_line.startswith("@@ "):
            parts = raw_line.split(" ")
            if len(parts) >= 3:
                m = hunk_re.match(parts[2])
                if m:
                    current_line = int(m.group(1))
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            # Pass a single-line list and patch the line number
            hits = scan_text_lines(current_file, [content], min_entropy)
            for hit in hits:
                findings.append(dataclasses.replace(hit, line=current_line))
            current_line += 1
    return findings


def run_demo() -> int:
    """Create a temporary sandbox with synthetic leaks and scan it."""
    with tempfile.TemporaryDirectory(prefix="secret-reaper-demo-") as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "config.py").write_text(
            "\n".join([
                "# Synthetic demo file — all keys are fake",
                'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
                'OPENAI_API_KEY = "sk-proj-1234567890abcdef1234567890abcdef"',
                'SAFE_PLACEHOLDER = "your_api_key_here"',
                'IGNORED = "gsk_1234567890abcdef12345678"  # secret-reaper: ignore',
                'custom_secret = "9fK2mP8qR4vX7zB1nL6wT3yH5jD0cG"',
            ]),
            encoding="utf-8",
        )
        (demo_dir / ".env.example").write_text(
            'DB_URL="postgres://user:pass@localhost:5432/app"\n',
            encoding="utf-8",
        )
        print(f"{ANSI_CYAN}{ANSI_BOLD}secret-reaper --demo{ANSI_RESET} (scanning temporary sandbox)\n")
        findings = []
        for fpath in iter_repo_files(demo_dir, set()):
            rel = str(fpath.relative_to(demo_dir))
            lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            findings.extend(scan_text_lines(rel, lines, min_entropy=3.8))
        print_human_report(findings, use_color=sys.stdout.isatty())
        return 0


def print_human_report(findings: list[Finding], use_color: bool) -> None:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{ANSI_RESET}" if use_color else text

    if not findings:
        print(c(ANSI_GREEN, "✔ secret-reaper: no leaked secrets detected."))
        return

    sev_color = {"CRITICAL": ANSI_RED, "HIGH": ANSI_RED, "MEDIUM": ANSI_YELLOW}
    print(c(ANSI_BOLD, f"✖ secret-reaper found {len(findings)} potential secret(s):\n"))

    for f in findings:
        color = sev_color.get(f.severity, ANSI_YELLOW)
        sev = c(color, f"[{f.severity}]")
        loc = c(ANSI_CYAN, f"{f.file}:{f.line}")
        print(f"  {sev} {loc}  {c(ANSI_BOLD, f.rule_id)}")
        print(f"       {f.description}")
        print(f"       {c(ANSI_DIM, f'match: {f.redacted_match} | entropy: {f.entropy}')}\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="secret-reaper",
        description="Zero-dependency secret & credential leak scanner.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .)")
    parser.add_argument("--staged", action="store_true", help="Scan only git staged additions (pre-commit mode)")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any finding is detected")
    parser.add_argument("--min-entropy", type=float, default=3.8, help="Entropy threshold for generic secrets (default: 3.8)")
    parser.add_argument("--ignore", action="append", default=[], help="Extra file or directory name to ignore (repeatable)")
    parser.add_argument("--demo", action="store_true", help="Run a safe demo against synthetic fake leaks")
    parser.add_argument("--version", action="version", version=f"secret-reaper {VERSION}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.demo:
        return run_demo()

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"secret-reaper: path not found: {root}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    if args.staged:
        findings = scan_staged_diff(root, args.min_entropy)
    elif root.is_file():
        lines = root.read_text(encoding="utf-8", errors="ignore").splitlines()
        findings = scan_text_lines(root.name, lines, args.min_entropy)
    else:
        extra_ignores = set(args.ignore)
        for fpath in iter_repo_files(root, extra_ignores):
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(fpath.relative_to(root))
            findings.extend(scan_text_lines(rel, text.splitlines(), args.min_entropy))

    if args.json:
        print(json.dumps([dataclasses.asdict(f) for f in findings], indent=2))
    else:
        print_human_report(findings, use_color=sys.stdout.isatty())

    if args.strict and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
