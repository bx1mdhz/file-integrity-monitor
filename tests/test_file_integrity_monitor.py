"""Tests for the File Integrity Monitor."""

import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import db as dbmod
from app import create_app
from cli import main as cli_main
from demo_data import DEMO_SETS, build_demo_tree, run_demo, tamper_demo_tree
from monitor import (
    compare_baseline,
    create_baseline,
    grade,
    hash_file,
    is_excluded,
    scan_directory,
    score_changes,
    severity_for,
)
from report import to_markdown


# ---------- helpers ----------

def _write(root, rel, content):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(content)
    return full


@pytest.fixture
def tree(tmp_path):
    _write(str(tmp_path), "etc/nginx.conf", "listen 80;\n")
    _write(str(tmp_path), "app/main.py", "print('hi')\n")
    _write(str(tmp_path), "docs/readme.txt", "hello\n")
    return str(tmp_path)


# ---------- hashing ----------

def test_hash_file_matches_sha256(tree):
    path = os.path.join(tree, "docs/readme.txt")
    expected = hashlib.sha256(b"hello\n").hexdigest()
    assert hash_file(path) == expected


def test_hash_file_missing_returns_none(tmp_path):
    assert hash_file(str(tmp_path / "nope.txt")) is None


def test_hash_file_changes_when_content_changes(tree):
    path = os.path.join(tree, "docs/readme.txt")
    before = hash_file(path)
    _write(tree, "docs/readme.txt", "different\n")
    assert hash_file(path) != before


# ---------- exclusions ----------

def test_is_excluded_default_patterns():
    assert is_excluded("app.log", ["*.log"])
    assert is_excluded("sub/app.log", ["*.log"])
    assert is_excluded("__pycache__/x.pyc", ["__pycache__/*"])
    assert is_excluded(".git/config", [".git/*"])
    assert not is_excluded("app.py", ["*.log"])


def test_scan_skips_excluded_files(tree):
    _write(tree, "debug.log", "noise\n")
    _write(tree, "cache/data.tmp", "noise\n")
    entries = scan_directory(tree)
    assert "debug.log" not in entries
    assert "cache/data.tmp" not in entries
    assert "etc/nginx.conf" in entries


def test_scan_with_custom_exclusion(tree):
    entries = scan_directory(tree, exclusions=["docs/*"])
    assert "docs/readme.txt" not in entries
    assert "app/main.py" in entries


def test_scan_skips_symlinks(tree, tmp_path):
    target = os.path.join(tree, "docs/readme.txt")
    link = str(tmp_path / "link.txt")
    os.symlink(target, link)
    entries = scan_directory(str(tmp_path))
    assert "link.txt" not in entries


# ---------- severity ----------

def test_severity_critical_files():
    assert severity_for("etc/passwd") == "critical"
    assert severity_for("etc/ssl/server.key") == "critical"
    assert severity_for("etc/ssh/sshd_config") == "critical"
    assert severity_for("home/user/.bashrc") == "critical"


def test_severity_high_files():
    assert severity_for("etc/nginx.conf") == "high"
    assert severity_for("deploy.sh") == "high"
    assert severity_for("app/settings.py") == "high"
    assert severity_for("config.yaml") == "high"


def test_severity_medium_and_low():
    assert severity_for("docs/readme.txt") == "medium"
    assert severity_for("photo.png") == "low"
    assert severity_for("data.bin") == "low"


# ---------- baseline & compare ----------

def test_create_baseline_counts_files(tree):
    baseline = create_baseline(tree)
    assert baseline["file_count"] == 3
    assert baseline["entries"]["etc/nginx.conf"]["size"] == 11
    assert len(baseline["entries"]["app/main.py"]["sha256"]) == 64


def test_create_baseline_rejects_non_directory(tmp_path):
    with pytest.raises(ValueError):
        create_baseline(str(tmp_path / "missing"))


def test_compare_no_changes(tree):
    baseline = create_baseline(tree)
    assert compare_baseline(baseline, scan_directory(tree)) == []


def test_compare_detects_modified(tree):
    baseline = create_baseline(tree)
    _write(tree, "etc/nginx.conf", "listen 8080;\n")
    changes = compare_baseline(baseline, scan_directory(tree))
    assert len(changes) == 1
    assert changes[0]["type"] == "modified"
    assert changes[0]["path"] == "etc/nginx.conf"
    assert changes[0]["severity"] == "high"
    assert changes[0]["old_sha256"] != changes[0]["new_sha256"]


def test_compare_detects_added_and_deleted(tree):
    baseline = create_baseline(tree)
    _write(tree, "newfile.txt", "new\n")
    os.remove(os.path.join(tree, "docs/readme.txt"))
    changes = compare_baseline(baseline, scan_directory(tree))
    by_type = {c["type"]: c for c in changes}
    assert by_type["added"]["path"] == "newfile.txt"
    assert by_type["deleted"]["path"] == "docs/readme.txt"
    assert len(changes) == 2


def test_compare_sorts_critical_first(tree):
    baseline = create_baseline(tree)
    _write(tree, "docs/readme.txt", "changed\n")
    _write(tree, "etc/nginx.conf", "changed\n")
    changes = compare_baseline(baseline, scan_directory(tree))
    assert changes[0]["path"] == "etc/nginx.conf"  # high before medium


# ---------- scoring ----------

def test_score_no_changes_is_100():
    assert score_changes([]) == 100
    assert grade(100) == "A"


def test_score_penalties_by_severity():
    def ch(sev, typ="modified"):
        return {"path": "x", "type": typ, "severity": sev}
    assert score_changes([ch("low")]) == 98
    assert score_changes([ch("medium")]) == 95
    assert score_changes([ch("high")]) == 88
    assert score_changes([ch("critical")]) == 75
    assert score_changes([ch("critical", "deleted")]) == 50  # double penalty


def test_grade_boundaries():
    assert grade(90) == "A" and grade(89) == "B"
    assert grade(75) == "B" and grade(74) == "C"
    assert grade(60) == "C" and grade(59) == "D"
    assert grade(40) == "D" and grade(39) == "F"
    assert grade(0) == "F"


# ---------- database ----------

def test_db_baseline_and_scan_roundtrip(tmp_path, tree):
    db_path = str(tmp_path / "test.db")
    baseline = create_baseline(tree, name="test")
    with dbmod.init_db(db_path) as conn:
        bid = dbmod.save_baseline(conn, baseline)
        loaded = dbmod.get_baseline(conn, bid)
        assert loaded["name"] == "test"
        assert loaded["file_count"] == 3
        assert loaded["entries"]["app/main.py"]["sha256"] == \
            baseline["entries"]["app/main.py"]["sha256"]
        changes = compare_baseline(baseline, scan_directory(tree))
        sid = dbmod.save_scan(conn, bid, tree, changes, 100, "A")
        scan = dbmod.get_scan(conn, sid)
        assert scan["score"] == 100 and scan["grade"] == "A"
        assert scan["added"] == 0 and scan["modified"] == 0
        assert dbmod.get_baseline(conn, 9999) is None
        assert dbmod.get_scan(conn, 9999) is None
        assert len(dbmod.list_baselines(conn)) == 1
        assert len(dbmod.list_scans(conn)) == 1


# ---------- report ----------

def test_report_clean(tree):
    baseline = create_baseline(tree)
    md = to_markdown(baseline, [])
    assert "100/100" in md
    assert "No changes detected" in md
    assert "KADIM Mohamed" in md


def test_report_with_changes(tree):
    baseline = create_baseline(tree)
    _write(tree, "etc/nginx.conf", "changed\n")
    changes = compare_baseline(baseline, scan_directory(tree))
    md = to_markdown(baseline, changes)
    assert "etc/nginx.conf" in md
    assert "modified" in md
    assert "high" in md
    assert "88/100" in md


# ---------- demo data ----------

def test_demo_tampered_server():
    result = run_demo("tampered-server")
    assert result is not None
    assert result["added"] == 1
    assert result["modified"] == 2
    assert result["deleted"] == 1
    paths = {c["path"] for c in result["changes"]}
    assert "etc/ssl/server.key" in paths
    assert "home/demo/backdoor.sh" in paths
    assert result["score"] < 100
    assert len(result["tampered"]) == 4


def test_demo_clean_server():
    result = run_demo("clean-server")
    assert result["changes"] == []
    assert result["score"] == 100
    assert result["grade"] == "A"


def test_demo_unknown_name_returns_none():
    assert run_demo("nope") is None


def test_demo_tree_and_tamper(tmp_path):
    root = build_demo_tree(str(tmp_path))
    assert os.path.isfile(os.path.join(root, "etc/nginx/nginx.conf"))
    assert os.path.isfile(os.path.join(root, "etc/ssl/server.key"))
    tampered = tamper_demo_tree(root)
    assert len(tampered) == 4
    assert not os.path.exists(os.path.join(root, "etc/ssl/server.key"))


def test_demo_sets_documented():
    assert set(DEMO_SETS) == {"tampered-server", "clean-server"}


# ---------- CLI ----------

def test_cli_baseline_scan_and_list(tmp_path, tree, capsys):
    db_path = str(tmp_path / "cli.db")
    assert cli_main(["--db", db_path, "baseline", tree, "--name", "cli"]) == 0
    out = capsys.readouterr().out
    assert "Baseline #1" in out and "3 files" in out
    _write(tree, "app/main.py", "changed\n")
    assert cli_main(["--db", db_path, "scan", tree, "--baseline", "1"]) == 2
    out = capsys.readouterr().out
    assert "score 88/100" in out
    assert cli_main(["--db", db_path, "list"]) == 0
    out = capsys.readouterr().out
    assert "Baselines:" in out and "Scans:" in out


def test_cli_scan_unknown_baseline(tmp_path, tree):
    db_path = str(tmp_path / "cli.db")
    assert cli_main(["--db", db_path, "scan", tree, "--baseline", "42"]) == 1


def test_cli_demo(tmp_path, capsys):
    assert cli_main(["demo", "clean-server"]) == 0
    assert "Score: 100/100" in capsys.readouterr().out


def test_cli_report(tmp_path, tree, capsys):
    db_path = str(tmp_path / "cli.db")
    cli_main(["--db", db_path, "baseline", tree])
    cli_main(["--db", db_path, "scan", tree, "--baseline", "1"])
    assert cli_main(["--db", db_path, "report", "1"]) == 0
    out = capsys.readouterr().out
    assert "# File Integrity Report" in out
    assert cli_main(["--db", db_path, "report", "99"]) == 1


# ---------- web UI ----------

@pytest.fixture
def client(tmp_path):
    app = create_app(str(tmp_path / "web.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_web_index_loads(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"File Integrity Monitor" in resp.data
    assert b"KADIM Mohamed" in resp.data


def test_web_baseline_and_scan_flow(client, tree):
    resp = client.post("/baseline", data={"directory": tree, "name": "web"})
    assert resp.status_code == 302
    resp = client.get("/")
    assert b"web" in resp.data
    _write(tree, "etc/nginx.conf", "tampered\n")
    resp = client.post("/scan/1", data={})
    assert resp.status_code == 302
    resp = client.get("/scan/1")
    assert resp.status_code == 200
    assert b"etc/nginx.conf" in resp.data
    assert b"modified" in resp.data
    resp = client.get("/scan/1.md")
    assert resp.status_code == 200
    assert b"File Integrity Report" in resp.data


def test_web_baseline_bad_directory(client):
    resp = client.post("/baseline", data={"directory": "/no/such/dir"})
    assert resp.status_code == 400
    assert b"Not a directory" in resp.data


def test_web_demo(client):
    resp = client.post("/demo", data={"demo": "tampered-server"})
    assert resp.status_code == 302
    resp = client.get("/scan/1")
    assert resp.status_code == 200
    assert b"backdoor.sh" in resp.data


def test_web_unknown_scan_404(client):
    assert client.get("/scan/999").status_code == 404
    assert client.get("/baseline/999").status_code == 404
