# secret-reaper

![secret-reaper banner](secret-reaper.jpg)

**Zero-dependency secret & credential leak scanner in pure Python.**  
Part of the **Reaper Suite** — fast, stdlib-only CLI guardrails for developers and AI coding agents.

## Why `secret-reaper`?
Most secret scanners require heavy binaries, Docker images, or third-party installs. `secret-reaper` is a single Python file that catches leaked keys using **vendor signatures + Shannon entropy** while automatically filtering out placeholders and `.env.example` templates.

## Features
- **Zero Dependencies:** Pure Python 3.9+ standard library.
- **Dual Detection Engine:** 14+ high-confidence signatures (AWS, OpenAI, Anthropic, Groq, Google/Gemini, GitHub, Stripe, Slack, SendGrid, JWTs, DB URIs, private keys, Discord webhooks) plus Shannon entropy scoring for custom secrets.
- **Pre-Commit Ready:** `--staged` scans only newly added lines in `git diff --cached`.
- **Safe Output:** Automatically redacts middle characters in terminal and JSON reports so logs never leak raw keys.
- **Low Noise:** Ignores binary files, lockfiles, `.env.example`, common placeholders, UUIDs, and lines marked `secret-reaper: ignore`.

## Quick Start

```bash
# Try it safely on synthetic leaks (no files left behind)
python3 secret_reaper.py --demo

# Scan your project
python3 secret_reaper.py .

# Fail CI or a pre-commit hook on any finding
python3 secret_reaper.py --staged --strict

# JSON output for pipelines
python3 secret_reaper.py . --json
