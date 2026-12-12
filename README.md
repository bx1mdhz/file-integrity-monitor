# File Integrity Monitor

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed

Monitor a directory you own for unauthorised changes. Create a baseline of SHA-256 hashes for every file, then scan later and get a report of files that were **added**, **modified**, or **deleted** — with a 0–100 integrity score, a letter grade, and severity per change. System and config files (password files, keys, configs, scripts) are flagged at higher severity than ordinary data files, because a changed config can mean a compromise, not just an edit.

Only hashes, sizes, and paths are stored — never file contents. The tool only reads files; it never changes, deletes, or executes anything it monitors.

## What it checks

| Change | Severity | Why it matters |
| --- | --- | --- |
| `passwd`, `shadow`, `sshd_config`, `authorized_keys`, `.bashrc`, `*.pem`, `*.key`, `*.service` changed | **critical** (−25) | A changed password file, key, or startup file can mean a compromise |
| `*.conf`, `*.yaml`, `*.env`, `*.sh`, `*.py`, `*.json`, `*.sql` changed | **high** (−12) | Configs and scripts decide what the system does |
| `*.txt`, `*.md`, `*.csv`, `*.html`, `*.css` changed | **medium** (−5) | Content changed — check whether it was expected |
| Other files changed | **low** (−2) | Noted, but usually harmless |
| Critical file **deleted** | double penalty (−50) | Losing a key or password file is worse than editing it |

Score starts at 100. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below 40.

Default exclusions (so logs and caches don't spam the report): `*.log`, `*.tmp`, `*.db`, `*.pyc`, `__pycache__/*`, `.git/*`, `node_modules/*`, `.venv/*`. Extra exclusions can be added per baseline (web UI) or with `--exclude` (CLI).

## What it does NOT do

- No file contents are stored or sent anywhere — only hashes.
- No changes to the monitored files: read-only hashing.
- No network access, no agents, no remote monitoring. This is a local tool for your own systems.

## ⚠️ Legal warning

**Only monitor systems and directories you own or have written permission to test.** Monitoring someone else's files without permission can be illegal. This tool is for defending your own systems.

## Run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Web UI (port 3131)
python app.py
# open http://127.0.0.1:3131

# Command line
python cli.py baseline /path/to/your/site --name my-site
python cli.py scan /path/to/your/site --baseline 1
python cli.py list
python cli.py report 1
python cli.py demo tampered-server
```

Exit codes for `scan`: `0` = no changes, `2` = changes found, `1` = error (e.g. unknown baseline). That makes it usable in a cron job or a monitoring script.

## Demo

Two built-in demos build a fake server tree in a temp directory — no real system is touched:

- **tampered-server**: edits `nginx.conf`, replaces `deploy.sh`, deletes `server.key`, and drops an unknown `backdoor.sh`. The scan catches all four (score 14/100, grade F).
- **clean-server**: baselines the same tree and scans it unchanged — 0 changes, score 100/100.

Run one from the web UI ("Try a demo") or the CLI: `python cli.py demo tampered-server`.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

## Files

| File | What it does |
| --- | --- |
| `monitor.py` | Core: SHA-256 hashing, directory walk, exclusions, severity, baseline, compare, scoring |
| `db.py` | SQLite storage for baselines and scans (paths + hashes only) |
| `report.py` | Markdown report for a scan |
| `demo_data.py` | Demo server tree + tamper scenario |
| `app.py` | Flask web UI (port 3131) |
| `cli.py` | Command line interface |
| `static/signature.svg` | KADIM Mohamed signature, shown in the page footer |
