#!/usr/bin/env python3
"""Scan a jar against fingerprint databases and write a short report.

Used by the GitHub Action in action.yml. It also runs on its own:

  python3 action_scan.py --jar app.jar --db production/db/log4j-core-2.14.1.json
"""
import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shaded_jar import read_jar, scan_jar  # noqa: E402


def expand(paths):
    out = []
    for item in paths:
        found = sorted(glob.glob(item))
        out.extend(found if found else [item])
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", required=True, help="jar file to scan")
    parser.add_argument("--db", action="append", default=[],
                        help="fingerprint database json or glob; repeatable")
    parser.add_argument("--report", default="shaded-jar-report.json",
                        help="where to write the json report")
    parser.add_argument("--fail-on-detect", action="store_true",
                        help="exit 1 when a known library is detected")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.jar):
        print(f"::error::jar not found: {args.jar}")
        return 2

    db_paths = expand(args.db)
    if not db_paths:
        here = os.path.dirname(os.path.abspath(__file__))
        db_paths = sorted(glob.glob(os.path.join(here, "production", "db", "*.json")))
        # The bundled set holds the seven libraries from the proof record.
        # Extra databases kept for comparison (another Log4j version, an
        # unrelated Guava) stay out of the default scan, because two
        # versions of one library can both pass the coverage line.
        skip = ("log4j-core-2.17.2.json", "guava-33.4.0-jre.json")
        db_paths = [p for p in db_paths if os.path.basename(p) not in skip]
    missing = [p for p in db_paths if not os.path.isfile(p)]
    if missing:
        print(f"::error::fingerprint database not found: {', '.join(missing)}")
        return 2

    classes, identity = read_jar(args.jar)
    parsed = (classes, identity, list(getattr(read_jar, "skipped", [])))
    results = []
    for db_path in db_paths:
        with open(db_path) as fh:
            db = json.load(fh)
        result = scan_jar(args.jar, db, parsed=parsed)
        result.pop("matches", None)
        result["db"] = db_path
        results.append(result)

    detected = [r for r in results if r["verdict"] == "ORIGIN DETECTED"]
    report = {
        "jar": args.jar,
        "scanned_classes": len(classes),
        "databases_checked": len(results),
        "detected": [
            {
                "library": f"{r['identity']['groupId']}:"
                           f"{r['identity']['artifactId']}:"
                           f"{r['identity']['version']}",
                "coverage": r["coverage"],
                "distinct_matched": r["distinct_matched"],
                "distinct_known": r["distinct_known"],
            }
            for r in detected
        ],
        "results": results,
    }
    with open(args.report, "w") as fh:
        json.dump(report, fh, indent=2)

    lines = [
        "## Shaded Jar Origin scan",
        "",
        f"Jar: `{args.jar}` ({len(classes)} classes), "
        f"{len(results)} fingerprint databases checked.",
        "",
    ]
    if detected:
        lines.append("| Library | Coverage | Classes matched |")
        lines.append("|---|---|---|")
        for item in report["detected"]:
            lines.append(
                f"| {item['library']} | {item['coverage']} | "
                f"{item['distinct_matched']} of {item['distinct_known']} |")
            print(f"::warning::shaded library detected: {item['library']} "
                  f"(coverage {item['coverage']})")
    else:
        lines.append("No known library detected in this jar.")
        print("No known library detected in this jar.")
    summary = "\n".join(lines) + "\n"
    print(summary)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a") as fh:
            fh.write(summary)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a") as fh:
            fh.write(f"detected-count={len(detected)}\n")
            fh.write(f"report={args.report}\n")
    if detected and args.fail_on_detect:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
