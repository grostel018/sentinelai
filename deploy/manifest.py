#!/usr/bin/env python3
"""SHA-256 manifest of the deployed files, computed the same way on the desktop and the victim.

    python3 deploy/manifest.py hash <root>       paths on stdin, one per line -> JSON {path: sha256}
    python3 deploy/manifest.py compare <a> <b>   prints "<status> <path>" per file + a summary; exit 1 unless all equal
    python3 deploy/manifest.py crlf <root>       paths on stdin -> shell scripts containing \\r; exit 1 if any

Standard library only: it runs on the victim (Python 3.14) and the desktop (3.12).
"""
import argparse
import hashlib
import json
import os
import sys

STATUSES = ("equal", "changed", "missing", "extra")


def build_manifest(root, paths):
    out = {}
    for rel in paths:
        with open(os.path.join(root, rel), "rb") as f:
            out[rel] = hashlib.sha256(f.read()).hexdigest()
    return out


def compare(local, remote):
    """Sorted (path, status); "missing" = on the desktop but not on the victim, "extra" = the reverse."""
    result = []
    for path in sorted(set(local) | set(remote)):
        if path not in remote:
            status = "missing"
        elif path not in local:
            status = "extra"
        else:
            status = "equal" if local[path] == remote[path] else "changed"
        result.append((path, status))
    return result


def _is_script(path, data):
    name = os.path.basename(path)
    return name.endswith(".sh") or name == "record-shell" or data.startswith(b"#!")


def find_crlf(root, paths):
    found = []
    for rel in paths:
        with open(os.path.join(root, rel), "rb") as f:
            data = f.read()
        if _is_script(rel, data) and b"\r" in data:
            found.append(rel)
    return found


def _stdin_paths():
    return [line.strip() for line in sys.stdin if line.strip()]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("hash").add_argument("root")
    c = sub.add_parser("compare")
    c.add_argument("local")
    c.add_argument("remote")
    sub.add_parser("crlf").add_argument("root")
    args = parser.parse_args(argv)

    if args.cmd == "hash":
        json.dump(build_manifest(args.root, _stdin_paths()), sys.stdout, indent=0, sort_keys=True)
        print()
        return 0
    if args.cmd == "compare":
        with open(args.local, encoding="utf-8") as f:    # not the Windows ANSI code page
            local = json.load(f)
        with open(args.remote, encoding="utf-8") as f:    # not the Windows ANSI code page
            remote = json.load(f)
        rows = compare(local, remote)
        counts = {s: 0 for s in STATUSES}
        for path, status in rows:
            counts[status] += 1
            print(f"{status} {path}")
        print(f"{len(rows)} files: " + ", ".join(f"{counts[s]} {s}" for s in STATUSES))
        return 0 if counts["equal"] == len(rows) else 1
    found = find_crlf(args.root, _stdin_paths())
    for path in found:
        print(path)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
