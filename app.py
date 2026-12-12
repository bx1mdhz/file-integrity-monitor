"""File Integrity Monitor — Flask web UI (port 3131).

Baseline a directory you own, then scan it later to find added,
modified, or deleted files. Only hashes are stored, never file
contents.
"""

import os

from flask import (
    Flask, abort, redirect, render_template, request, url_for,
)

import db as dbmod
from demo_data import DEMO_SETS, run_demo
from monitor import (
    compare_baseline,
    create_baseline,
    grade,
    scan_directory,
    score_changes,
)
from report import to_markdown

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "integrity.db"
)


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or DEFAULT_DB

    def conn():
        return dbmod.init_db(app.config["DB_PATH"])

    @app.route("/")
    def index():
        with conn() as c:
            baselines = dbmod.list_baselines(c)
            scans = dbmod.list_scans(c)
        return render_template("index.html", demos=DEMO_SETS,
                               baselines=baselines, scans=scans)

    @app.route("/baseline", methods=["POST"])
    def baseline():
        directory = (request.form.get("directory") or "").strip()
        name = (request.form.get("name") or "").strip() or None
        excludes = [
            line.strip()
            for line in (request.form.get("excludes") or "").splitlines()
            if line.strip()
        ]
        if not directory or not os.path.isdir(directory):
            with conn() as c:
                return render_template(
                    "index.html", demos=DEMO_SETS,
                    baselines=dbmod.list_baselines(c),
                    scans=dbmod.list_scans(c),
                    error=f"Not a directory: {directory or '(empty)'}"), 400
        try:
            record = create_baseline(directory, exclusions=excludes,
                                     name=name)
        except ValueError as exc:
            with conn() as c:
                return render_template(
                    "index.html", demos=DEMO_SETS,
                    baselines=dbmod.list_baselines(c),
                    scans=dbmod.list_scans(c),
                    error=str(exc)), 400
        with conn() as c:
            bid = dbmod.save_baseline(c, record)
        return redirect(url_for("view_baseline", baseline_id=bid))

    @app.route("/baseline/<int:baseline_id>")
    def view_baseline(baseline_id):
        with conn() as c:
            baseline = dbmod.get_baseline(c, baseline_id)
            scans = dbmod.list_scans(c)
        if baseline is None:
            abort(404)
        related = [s for s in scans if s["baseline_id"] == baseline_id]
        return render_template("baseline.html", baseline=baseline,
                               scans=related)

    @app.route("/scan/<int:baseline_id>", methods=["POST"])
    def scan(baseline_id):
        directory = (request.form.get("directory") or "").strip()
        with conn() as c:
            baseline = dbmod.get_baseline(c, baseline_id)
        if baseline is None:
            abort(404)
        target = directory or baseline["root"]
        if not os.path.isdir(target):
            return redirect(url_for("view_baseline",
                                    baseline_id=baseline_id))
        current = scan_directory(target)
        changes = compare_baseline(baseline, current)
        score = score_changes(changes)
        with conn() as c:
            sid = dbmod.save_scan(c, baseline_id, target, changes,
                                  score, grade(score))
        return redirect(url_for("view_scan", scan_id=sid))

    @app.route("/scan/<int:scan_id>")
    def view_scan(scan_id):
        with conn() as c:
            scan = dbmod.get_scan(c, scan_id)
            baseline = (dbmod.get_baseline(c, scan["baseline_id"])
                        if scan and scan["baseline_id"] else None)
        if scan is None:
            abort(404)
        return render_template("report.html", scan=scan,
                               baseline=baseline)

    @app.route("/scan/<int:scan_id>.md")
    def view_scan_md(scan_id):
        with conn() as c:
            scan = dbmod.get_scan(c, scan_id)
            baseline = (dbmod.get_baseline(c, scan["baseline_id"])
                        if scan and scan["baseline_id"] else None)
        if scan is None:
            abort(404)
        if baseline is None:
            baseline = {"name": "(unknown)", "root": scan["root"],
                        "created_at": "?", "file_count": 0}
        return to_markdown(baseline, scan["changes"], root=scan["root"]), \
            200, {"Content-Type": "text/markdown; charset=utf-8"}

    @app.route("/demo", methods=["POST"])
    def demo():
        name = (request.form.get("demo") or "tampered-server").strip()
        result = run_demo(name)
        if result is None:
            abort(404)
        baseline = result["baseline"]
        with conn() as c:
            bid = dbmod.save_baseline(c, baseline)
            sid = dbmod.save_scan(c, bid, result["root"],
                                  result["changes"], result["score"],
                                  result["grade"])
        return redirect(url_for("view_scan", scan_id=sid))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=3131, debug=False)
