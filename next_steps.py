#!/usr/bin/env python3
"""Next-step proof runs (29 Dec 2026): version ranking + scan summaries.

Usage: python3 next_steps.py version-rank <jar> <db.json>...
Rank by exact fingerprint matches first, then coverage. Correct version
should rank 1 even when neighbour versions also cross the detect line.
"""
import json
import sys

import shaded_jar as sj


def version_rank(jar_path, db_paths):
    classes, identity = sj.read_jar(jar_path)
    parsed = (classes, identity, list(sj.read_jar.skipped))
    rows = []
    for db_path in db_paths:
        with open(db_path) as fh:
            db = json.load(fh)
        r = sj.scan_jar(jar_path, db, parsed=parsed)
        rows.append({
            "identity": db["identity"],
            "verdict": r["verdict"],
            "coverage": r["coverage"],
            "exact_fingerprint_matches": r["exact_fingerprint_matches"],
            "distinct_matched": r["distinct_matched"],
            "distinct_known": r["distinct_known"],
        })
    rows.sort(key=lambda x: (x["exact_fingerprint_matches"], x["coverage"]),
              reverse=True)
    for i, row in enumerate(rows, 1):
        row["rank"] = i
    return rows


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[1] != "version-rank":
        print(__doc__)
        sys.exit(2)
    print(json.dumps(version_rank(sys.argv[2], sys.argv[3:]), indent=2))
