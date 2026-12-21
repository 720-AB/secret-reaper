---
name: secret-reaper
description: Prevent leaked API keys, tokens, private keys, and high-entropy credentials before committing or pushing code.
---

# secret-reaper Guardrail

Before finishing any coding task that edits configuration files, API integrations, `.env` handling, or commits changes, run `secret-reaper` to ensure no secrets are hardcoded.

## When to Run
- After creating or modifying files containing API clients, auth logic, webhooks, or database URLs.
- Before running `git commit` or `git push`.

## Commands
```bash
# Scan the current repository
python3 secret_reaper.py . --strict

# Pre-commit check (staged diff only)
python3 secret_reaper.py --staged --strict

# Machine-readable output
python3 secret_reaper.py . --json
