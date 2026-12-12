"""File Integrity Monitor — command line interface.

Only monitor directories you own or have written permission to test.
The tool only reads files and hashes them; it never modifies them.

Usage:
    python cli.py baseline <directory> [--name NAME] [--exclude PATTERN ...]
    python cli.py scan <directory> --baseline ID [--db PATH]
    python cli.py list [--db PATH]
    python cli.py demo [tampered-server|clean-server]
    python cli.py report <scan-id> [--db PATH]
"""

import argparse
import os
import sys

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


def _print_changes(changes):
    if not changes:
        print("No changes detected. Everything matches the baseline.")
        return
    for c in changes:
        print(f"[{c['severity'].upper():8}] {c['type']:8} {c['path']}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="File Integrity Monitor — baseline a directory, "
        "then scan it later for added, modified, or deleted files."
    )
    parser.add_argument("--db", default=DEFAULT_DB,
                        help="SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser("baseline", help="Create a baseline")
    p_base.add_argument("directory")
    p_base.add_argument("--name")
    p_base.add_argument("--exclude", action="append", default=[])

    p_scan = sub.add_parser("scan", help="Scan against a baseline")
    p_scan.add_argument("directory")
    p_scan.add_argument("--baseline", required=True, type=int)

    sub.add_parser("list", help="List baselines and scans")

    p_demo = sub.add_parser("demo", help="Run a built-in demo")
    p_demo.add_argument("name", nargs="?", default="tampered-server",
                        choices=list(DEMO_SETS))

    p_report = sub.add_parser("report", help="Print a Markdown report")
    p_report.add_argument("scan_id", type=int)

    args = parser.parse_args(argv)

    if args.command == "baseline":
        baseline = create_baseline(
            args.directory, exclusions=args.exclude, name=args.name
        )
        with dbmod.init_db(args.db) as conn:
            bid = dbmod.save_baseline(conn, baseline)
        print(f"Baseline #{bid} '{baseline['name']}' created: "
              f"{baseline['file_count']} files under {baseline['root']}")
        return 0

    if args.command == "scan":
        with dbmod.init_db(args.db) as conn:
            baseline = dbmod.get_baseline(conn, args.baseline)
        if baseline is None:
            print(f"No baseline with id {args.baseline}.", file=sys.stderr)
            return 1
        current = scan_directory(args.directory)
        changes = compare_baseline(baseline, current)
        score = score_changes(changes)
        with dbmod.init_db(args.db) as conn:
            sid = dbmod.save_scan(conn, baseline["id"], args.directory,
                                  changes, score, grade(score))
        print(f"Scan #{sid} vs baseline #{baseline['id']} "
              f"'{baseline['name']}': score {score}/100 "
              f"(grade {grade(score)})")
        print(f"Added: {sum(1 for c in changes if c['type'] == 'added')}, "
              f"modified: {sum(1 for c in changes if c['type'] == 'modified')}, "
              f"deleted: {sum(1 for c in changes if c['type'] == 'deleted')}")
        _print_changes(changes)
        return 0 if not changes else 2

    if args.command == "list":
        with dbmod.init_db(args.db) as conn:
            baselines = dbmod.list_baselines(conn)
            scans = dbmod.list_scans(conn)
        print("Baselines:")
        for b in baselines:
            print(f"  #{b['id']} {b['name']} — {b['file_count']} files — "
                  f"{b['root']} ({b['created_at']})")
        print("Scans:")
        for s in scans:
            print(f"  #{s['id']} baseline #{s['baseline_id']} — "
                  f"score {s['score']}/100 ({s['grade']}) — "
                  f"+{s['added']} ~{s['modified']} -{s['deleted']} "
                  f"({s['created_at']})")
        return 0

    if args.command == "demo":
        result = run_demo(args.name)
        print(f"Demo: {result['title']}")
        print(f"Directory: {result['root']}")
        for t in result["tampered"]:
            print(f"  tampered: {t}")
        print(f"Score: {result['score']}/100 (grade {result['grade']}) — "
              f"added {result['added']}, modified {result['modified']}, "
              f"deleted {result['deleted']}")
        _print_changes(result["changes"])
        return 0

    if args.command == "report":
        with dbmod.init_db(args.db) as conn:
            scan = dbmod.get_scan(conn, args.scan_id)
            baseline = (dbmod.get_baseline(conn, scan["baseline_id"])
                        if scan and scan["baseline_id"] else None)
        if scan is None:
            print(f"No scan with id {args.scan_id}.", file=sys.stderr)
            return 1
        if baseline is None:
            baseline = {"name": "(unknown)", "root": scan["root"],
                        "created_at": "?", "file_count": 0}
        print(to_markdown(baseline, scan["changes"], root=scan["root"]))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
