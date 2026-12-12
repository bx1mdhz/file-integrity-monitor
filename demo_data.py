"""Demo data for the File Integrity Monitor.

Builds a small fake server directory tree (config, scripts, web files,
keys, logs), baselines it, then tampers with it the way an attacker or
a bad update would: edits a config, replaces a script, deletes a key
file, and drops an unknown file. All files are plain text, all content
is fake, and nothing here touches a real system.
"""

import os
import tempfile

from monitor import (
    compare_baseline,
    create_baseline,
    grade,
    scan_directory,
    score_changes,
)

DEMO_SETS = {
    "tampered-server": {
        "title": "Tampered demo server",
        "description": "Baseline a small server tree, then tamper with it: "
        "edit nginx.conf, replace deploy.sh, delete server.key, and add "
        "an unknown backdoor.sh. The scan should catch all four.",
    },
    "clean-server": {
        "title": "Clean demo server",
        "description": "Baseline the same server tree and scan it again "
        "with no changes. The scan should report 0 changes, score 100.",
    },
}

# path -> file contents (all fake, all plain text)
DEMO_TREE = {
    "etc/nginx/nginx.conf": (
        "user www-data;\nworker_processes auto;\n"
        "events { worker_connections 1024; }\n"
        "http { include mime.types; server { listen 80; } }\n"
    ),
    "etc/ssh/sshd_config": (
        "# Fake demo sshd config\nPort 22\nPermitRootLogin no\n"
        "PasswordAuthentication no\n"
    ),
    "etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "demo:x:1000:1000:Demo User:/home/demo:/bin/bash\n"
    ),
    "home/demo/deploy.sh": (
        "#!/bin/bash\n# Fake demo deploy script\necho 'Deploying demo app...'\n"
    ),
    "home/demo/app.py": (
        "# Fake demo app\nprint('Hello from the demo server')\n"
    ),
    "var/www/index.html": (
        "<!DOCTYPE html>\n<html><body><h1>Demo site</h1></body></html>\n"
    ),
    "var/www/style.css": "body { font-family: sans-serif; }\n",
    "etc/ssl/server.key": "-----BEGIN FAKE PRIVATE KEY-----\nDEMOKEYDEMOKEYDEMOKEY\n-----END FAKE PRIVATE KEY-----\n",
    "var/log/app.log": "2026-12-12 demo started\n",
    "README.txt": "Demo server tree for the File Integrity Monitor.\n",
}


def build_demo_tree(root):
    """Create the demo directory tree under root. Returns the root path."""
    for rel_path, content in DEMO_TREE.items():
        full = os.path.join(root, rel_path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(content)
    return root


def tamper_demo_tree(root):
    """Tamper with the demo tree after baselining. Returns a list of
    human-readable descriptions of what was changed."""
    tampered = []
    # 1. Edit a config file (high severity).
    conf = os.path.join(root, "etc/nginx/nginx.conf")
    with open(conf, "a", encoding="utf-8") as fh:
        fh.write("server { listen 8080; # injected by demo tamper }\n")
    tampered.append("Modified etc/nginx/nginx.conf (config edited)")
    # 2. Replace a script (high severity).
    script = os.path.join(root, "home/demo/deploy.sh")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/bash\n# REPLACED by demo tamper\necho 'pwned'\n")
    tampered.append("Modified home/demo/deploy.sh (script replaced)")
    # 3. Delete a key file (critical severity).
    os.remove(os.path.join(root, "etc/ssl/server.key"))
    tampered.append("Deleted etc/ssl/server.key (key file gone)")
    # 4. Drop an unknown file (medium severity).
    with open(os.path.join(root, "home/demo/backdoor.sh"), "w",
              encoding="utf-8") as fh:
        fh.write("#!/bin/bash\n# Unknown file dropped by demo tamper\n")
    tampered.append("Added home/demo/backdoor.sh (unknown file)")
    return tampered


def run_demo(name, base_dir=None):
    """Run a demo end-to-end. Returns a result dict, or None if the
    demo name is unknown. The demo tree lives in a temp directory."""
    if name not in DEMO_SETS:
        return None
    workdir = base_dir or tempfile.mkdtemp(prefix="fim-demo-")
    root = os.path.join(workdir, "demo-server")
    os.makedirs(root, exist_ok=True)
    build_demo_tree(root)
    baseline = create_baseline(root, name=f"demo-{name}")
    tampered = []
    if name == "tampered-server":
        tampered = tamper_demo_tree(root)
    current = scan_directory(root)
    changes = compare_baseline(baseline, current)
    score = score_changes(changes)
    return {
        "demo": name,
        "title": DEMO_SETS[name]["title"],
        "description": DEMO_SETS[name]["description"],
        "root": root,
        "baseline": baseline,
        "tampered": tampered,
        "changes": changes,
        "score": score,
        "grade": grade(score),
        "added": sum(1 for c in changes if c["type"] == "added"),
        "modified": sum(1 for c in changes if c["type"] == "modified"),
        "deleted": sum(1 for c in changes if c["type"] == "deleted"),
    }
