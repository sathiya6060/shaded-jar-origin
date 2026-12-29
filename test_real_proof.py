#!/usr/bin/env python3
"""Real-jar proof tests (29 Dec 2026): real Log4j 2.14.1 from Maven Central,
shaded copy (package renamed, metadata stripped), unrelated commons-lang3.
Needs real/*.jar fixtures; skipped if absent."""
import os
import unittest

import shaded_jar

HERE = os.path.dirname(os.path.abspath(__file__))
REAL = os.path.join(HERE, "real")
ORIGINAL = os.path.join(REAL, "log4j-core-2.14.1.jar")
SHADED = os.path.join(REAL, "shaded-log4j.jar")
UNRELATED = os.path.join(REAL, "commons-lang3-3.14.0.jar")


@unittest.skipUnless(all(os.path.exists(p) for p in (ORIGINAL, SHADED, UNRELATED)),
                     "real jars not downloaded")
class TestRealProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = shaded_jar.index_jar(ORIGINAL)

    def test_baseline_misses_shaded_real_jar(self):
        result = shaded_jar.baseline_scan(SHADED, "org/apache/logging/log4j")
        self.assertEqual(result["verdict"], "MISSED")
        self.assertIsNone(result["metadata_identity"])
        self.assertEqual(result["classes_under_known_package"], [])

    def test_shaded_real_log4j_detected(self):
        result = shaded_jar.scan_jar(SHADED, self.db)
        self.assertEqual(result["verdict"], "ORIGIN DETECTED")
        self.assertEqual(result["identity"], {
            "groupId": "org.apache.logging.log4j",
            "artifactId": "log4j-core", "version": "2.14.1"})
        self.assertGreaterEqual(result["coverage"], 0.5)

    def test_unrelated_real_jar_no_match(self):
        result = shaded_jar.scan_jar(UNRELATED, self.db)
        self.assertEqual(result["verdict"], "NO MATCH")
        self.assertIsNone(result["identity"])
        self.assertLess(result["coverage"], 0.5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
