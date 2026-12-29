"""Next-step proof tests (29 Dec 2026): obfuscation, minimizeJar,
Gradle Shadow, version ranking. Honest limits encoded as tests:
obfuscation FAILS detection today, minimizeJar partial. Skips if
artifacts missing (build steps in REPORT.md)."""
import json
import os
import unittest

import shaded_jar as sj
from next_steps import version_rank

ROOT = os.path.dirname(os.path.abspath(__file__))
LIBS = ["log4j-core-2.14.1", "log4j-api-2.14.1", "commons-lang3-3.14.0",
        "gson-2.11.0", "jackson-databind-2.18.2", "jackson-core-2.18.2",
        "jackson-annotations-2.18.2"]


def scan_all(jar):
    classes, identity = sj.read_jar(jar)
    parsed = (classes, identity, list(sj.read_jar.skipped))
    out = {}
    for name in LIBS:
        with open(os.path.join(ROOT, "production/db", name + ".json")) as fh:
            out[name] = sj.scan_jar(jar, json.load(fh), parsed=parsed)
    return out


OBF = os.path.join(ROOT, "next/obfuscated.jar")
MIN = os.path.join(ROOT, "next/minimize/target/fatapp-1.0.jar")
GRADLE = os.path.join(ROOT, "next/gradle-app/build/libs/gradle-fatapp-1.0.jar")
FAT = os.path.join(ROOT, "production/app/target/fatapp-1.0.jar")


@unittest.skipUnless(os.path.exists(OBF), "obfuscated jar not built")
class TestObfuscation(unittest.TestCase):
    def test_full_obfuscation_defeats_detection_today(self):
        # ProGuard renames methods/fields too; fingerprint names break.
        results = scan_all(OBF)
        detected = [n for n, r in results.items()
                    if r["verdict"] == "ORIGIN DETECTED"]
        self.assertEqual(detected, [])


@unittest.skipUnless(os.path.exists(MIN), "minimize jar not built")
class TestMinimizeJar(unittest.TestCase):
    def test_minimize_partial_detection(self):
        results = scan_all(MIN)
        detected = {n for n, r in results.items()
                    if r["verdict"] == "ORIGIN DETECTED"}
        self.assertEqual(len(detected), 5)
        self.assertNotIn("log4j-core-2.14.1", detected)
        self.assertNotIn("commons-lang3-3.14.0", detected)


@unittest.skipUnless(os.path.exists(GRADLE), "gradle fat jar not built")
class TestGradleShadow(unittest.TestCase):
    def test_gradle_shadow_all_detected(self):
        results = scan_all(GRADLE)
        for name, r in results.items():
            self.assertEqual(r["verdict"], "ORIGIN DETECTED", name)


@unittest.skipUnless(os.path.exists(FAT), "fat jar not built")
class TestVersionRanking(unittest.TestCase):
    def test_correct_version_ranks_first_of_five(self):
        dbs = [os.path.join(ROOT, "production/db/log4j-core-2.14.1.json"),
               os.path.join(ROOT, "production/db/log4j-core-2.17.2.json"),
               os.path.join(ROOT, "next/versions/log4j-core-2.12.4.json"),
               os.path.join(ROOT, "next/versions/log4j-core-2.20.0.json"),
               os.path.join(ROOT, "next/versions/log4j-core-2.23.1.json")]
        if not all(os.path.exists(d) for d in dbs):
            self.skipTest("version DBs missing")
        rows = version_rank(FAT, dbs)
        self.assertEqual(rows[0]["identity"]["version"], "2.14.1")
        self.assertEqual(len(rows), 5)


if __name__ == "__main__":
    unittest.main()
