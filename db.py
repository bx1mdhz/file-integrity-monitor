"""SQLite storage for baselines and integrity scans.

Only file paths, hashes, sizes and change lists are stored — never
file contents. A hash lets you detect a change without keeping a copy
of the file itself.
"""

import json
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    root TEXT NOT NULL,
    file_count INTEGER,
    entries_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_id INTEGER,
    root TEXT NOT NULL,
    added INTEGER,
    modified INTEGER,
    deleted INTEGER,
    score INTEGER,
    grade TEXT,
    changes_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (baseline_id) REFERENCES baselines(id)
);
"""


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def save_baseline(conn, baseline):
    cur = conn.execute(
        "INSERT INTO baselines (name, root, file_count, entries_json,"
        " created_at) VALUES (?, ?, ?, ?, ?)",
        (
            baseline["name"],
            baseline["root"],
            baseline["file_count"],
            json.dumps(baseline["entries"]),
            baseline["created_at"],
        ),
    )
    conn.commit()
    return cur.lastrowid


def get_baseline(conn, baseline_id):
    row = conn.execute(
        "SELECT * FROM baselines WHERE id = ?", (baseline_id,)
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "name": row["name"],
        "root": row["root"],
        "file_count": row["file_count"],
        "entries": json.loads(row["entries_json"]),
        "created_at": row["created_at"],
    }


def list_baselines(conn):
    rows = conn.execute(
        "SELECT * FROM baselines ORDER BY id DESC"
    ).fetchall()
    return [
        {
            "id": r["id"],
            "name": r["name"],
            "root": r["root"],
            "file_count": r["file_count"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def save_scan(conn, baseline_id, root, changes, score, grade_value):
    added = sum(1 for c in changes if c["type"] == "added")
    modified = sum(1 for c in changes if c["type"] == "modified")
    deleted = sum(1 for c in changes if c["type"] == "deleted")
    cur = conn.execute(
        "INSERT INTO scans (baseline_id, root, added, modified, deleted,"
        " score, grade, changes_json, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            baseline_id,
            root,
            added,
            modified,
            deleted,
            score,
            grade_value,
            json.dumps(changes),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    return cur.lastrowid


def get_scan(conn, scan_id):
    row = conn.execute(
        "SELECT * FROM scans WHERE id = ?", (scan_id,)
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "baseline_id": row["baseline_id"],
        "root": row["root"],
        "added": row["added"],
        "modified": row["modified"],
        "deleted": row["deleted"],
        "score": row["score"],
        "grade": row["grade"],
        "changes": json.loads(row["changes_json"]),
        "created_at": row["created_at"],
    }


def list_scans(conn, limit=20):
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [
        {
            "id": r["id"],
            "baseline_id": r["baseline_id"],
            "root": r["root"],
            "added": r["added"],
            "modified": r["modified"],
            "deleted": r["deleted"],
            "score": r["score"],
            "grade": r["grade"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
