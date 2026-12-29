"""Production proof tests: real Maven Shade fat jar, 7 libraries relocated.

Artifacts under production/ (built 29 Dec 2026). Skips if fat jar missing.
"""
import json
import os
import unittest

import shaded_jar as sj

ROOT = os.path.dirname(os.path.abspath(__file__))
FAT = os.path.join(ROOT, "production/app/target/fatapp-1.0.jar")
GUAVA = os.path.join(ROOT, "production/libs/guava-33.4.0-jre.jar")
DB = os.path.join(ROOT, "production/db")
LIBS = ["log4j-core-2.14.1", "log4j-api-2.14.1", "commons-lang3-3.14.0",
        "gson-2.11.0", "jackson-databind-2.18.2", "jackson-core-2.18.2",
        "jackson-annotations-2.18.2"]


def load_db(name):
    with open(os.path.join(DB, name + ".json")) as fh:
        return json.load(fh)


@unittest.skipUnless(os.path.exists(FAT), "fat jar not built")
class ProductionProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        classes, identity = sj.read_jar(FAT)
        cls.parsed = (classes, identity, list(sj.read_jar.skipped))
        cls.results = {name: sj.scan_jar(FAT, load_db(name), parsed=cls.parsed)
                       for name in LIBS}

    def test_all_seven_libraries_detected(self):
        for name, result in self.results.items():
            self.assertEqual(result["verdict"], "ORIGIN DETECTED", name)
            self.assertGreaterEqual(result["coverage"], 0.7, name)

    def test_no_metadata_identity_in_fat_jar(self):
        for result in self.results.values():
            self.assertIsNone(result["metadata_identity"])

    def test_guava_false_positive_no_match(self):
        result = sj.scan_jar(FAT, load_db("guava-33.4.0-jre"), parsed=self.parsed)
        self.assertEqual(result["verdict"], "NO MATCH")
        self.assertLess(result["coverage"], 0.1)

    def test_guava_jar_no_match_against_libraries(self):
        classes, identity = sj.read_jar(GUAVA)
        parsed = (classes, identity, [])
        for name in LIBS:
            result = sj.scan_jar(GUAVA, load_db(name), parsed=parsed)
            self.assertEqual(result["verdict"], "NO MATCH", name)

    def test_correct_version_beats_newer_version(self):
        wrong = sj.scan_jar(FAT, load_db("log4j-core-2.17.2"), parsed=self.parsed)
        right = self.results["log4j-core-2.14.1"]
        self.assertGreater(right["coverage"], wrong["coverage"])
        self.assertGreater(right["exact_fingerprint_matches"],
                           wrong["exact_fingerprint_matches"])

    def test_no_skipped_classes(self):
        for result in self.results.values():
            self.assertEqual(result["skipped_classes"], [])


if __name__ == "__main__":
    unittest.main()
