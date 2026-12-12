"""File Integrity Monitor — defensive file-change detection only.

Creates a baseline of SHA-256 hashes for every file in a directory you
own (or have permission to monitor), then scans later and reports which
files were added, modified, or deleted. System and config files are
flagged at higher severity than ordinary data files.

Only monitor systems and directories you own or have written
permission to test. This tool only reads files and hashes them; it
never changes, deletes, or executes anything it monitors.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
from datetime import datetime, timezone

__all__ = [
    "hash_file",
    "is_excluded",
    "scan_directory",
    "create_baseline",
    "compare_baseline",
    "severity_for",
    "score_changes",
    "grade",
    "DEFAULT_EXCLUSIONS",
]

# Files that are almost always noise: caches, logs, temp files, VCS data,
# and the monitor's own database. Excluded from baselines by default.
DEFAULT_EXCLUSIONS = [
    "*.log",
    "*.tmp",
    "*.swp",
    "*.db",
    "*.db-journal",
    "__pycache__/*",
    ".git/*",
    ".git",
    "node_modules/*",
    ".venv/*",
    "venv/*",
    "*.pyc",
]

# Extensions / names that matter most if they change: a changed config,
# script, key, or service file can mean a compromise, not just an edit.
CRITICAL_NAMES = {
    "passwd", "shadow", "gshadow", "hosts", "sshd_config", "sudoers",
    "authorized_keys", "id_rsa", "id_ed25519", ".bashrc", ".zshrc",
    ".profile", "crontab", "fstab",
}
CRITICAL_EXTS = {".pem", ".key", ".p12", ".pfx", ".service", ".timer"}
HIGH_EXTS = {
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".env",
    ".sh", ".bash", ".py", ".pl", ".rb", ".php", ".js", ".json",
    ".xml", ".sql", ".htaccess",
}
HIGH_NAMES = {"dockerfile", "makefile", "requirements.txt"}

SEVERITY_WEIGHTS = {"critical": 25, "high": 12, "medium": 5, "low": 2}


def hash_file(path):
    """Return the SHA-256 hex digest of a file, or None if unreadable."""
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return None


def is_excluded(rel_path, patterns):
    """True if a slash-separated relative path matches any glob pattern."""
    rel = rel_path.replace(os.sep, "/")
    for pattern in patterns:
        pat = pattern.replace(os.sep, "/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(
            os.path.basename(rel), pat
        ):
            return True
        # A directory pattern like ".git/*" also excludes the dir itself.
        if pat.endswith("/*") and rel == pat[:-2]:
            return True
    return False


def severity_for(rel_path):
    """Severity of a change to this file: critical / high / medium / low."""
    name = os.path.basename(rel_path).lower()
    _root, ext = os.path.splitext(name)
    if name in CRITICAL_NAMES or ext in CRITICAL_EXTS:
        return "critical"
    if ext in HIGH_EXTS or name in HIGH_NAMES:
        return "high"
    if ext in {".txt", ".md", ".csv", ".html", ".css"}:
        return "medium"
    return "low"


def scan_directory(root, exclusions=None):
    """Hash every readable file under root.

    Returns {relative_path: {"sha256": ..., "size": ..., "mtime": ...}}.
    Symlinks are skipped (only real files are hashed). Unreadable files
    are recorded with sha256=None so a later scan can still notice them.
    """
    patterns = list(DEFAULT_EXCLUSIONS)
    if exclusions:
        patterns.extend(exclusions)
    root = os.path.abspath(root)
    entries = {}
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune excluded directories so we never descend into them.
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = [
            d
            for d in dirnames
            if not is_excluded(
                d if rel_dir == "." else rel_dir + "/" + d, patterns
            )
        ]
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if is_excluded(rel, patterns):
                continue
            try:
                stat = os.stat(full)
            except OSError:
                continue
            entries[rel] = {
                "sha256": hash_file(full),
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            }
    return entries


def create_baseline(root, exclusions=None, name=None):
    """Build a baseline record for a directory."""
    if not os.path.isdir(root):
        raise ValueError(f"Not a directory: {root}")
    entries = scan_directory(root, exclusions)
    return {
        "name": name or os.path.basename(os.path.abspath(root)) or root,
        "root": os.path.abspath(root),
        "entries": entries,
        "file_count": len(entries),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def compare_baseline(baseline, current_entries):
    """Diff a baseline against a fresh scan.

    Returns a list of change dicts, each with path, type
    (added / modified / deleted), severity, and old/new hashes.
    Sorted worst-first: critical, then high, medium, low, then path.
    """
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    old = baseline["entries"]
    changes = []
    for path, entry in current_entries.items():
        if path not in old:
            changes.append({
                "path": path, "type": "added",
                "severity": severity_for(path),
                "old_sha256": None, "new_sha256": entry["sha256"],
                "old_size": None, "new_size": entry["size"],
            })
        elif old[path]["sha256"] != entry["sha256"]:
            changes.append({
                "path": path, "type": "modified",
                "severity": severity_for(path),
                "old_sha256": old[path]["sha256"],
                "new_sha256": entry["sha256"],
                "old_size": old[path]["size"],
                "new_size": entry["size"],
            })
    for path, entry in old.items():
        if path not in current_entries:
            changes.append({
                "path": path, "type": "deleted",
                "severity": severity_for(path),
                "old_sha256": entry["sha256"], "new_sha256": None,
                "old_size": entry["size"], "new_size": None,
            })
    changes.sort(key=lambda c: (order[c["severity"]], c["path"]))
    return changes


def score_changes(changes):
    """0-100 integrity score. Starts at 100, drops per change by severity.

    Critical -25, high -12, medium -5, low -2. A deleted critical file
    costs double: losing a key or password file is worse than editing it.
    """
    score = 100
    for change in changes:
        penalty = SEVERITY_WEIGHTS[change["severity"]]
        if change["type"] == "deleted" and change["severity"] == "critical":
            penalty *= 2
        score -= penalty
    return max(0, score)


def grade(score):
    """Letter grade for an integrity score."""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
