#!/usr/bin/env python3
"""Proof tests: fingerprint detects origin after shading; baseline misses."""
import os
import unittest

import make_test_jars
import shaded_jar

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def setUpModule():
    make_test_jars.main()


class TestParser(unittest.TestCase):
    def test_parser_reads_class(self):
        classes, identity = shaded_jar.read_jar(os.path.join(FIX, "original.jar"))
        self.assertEqual(identity, {"groupId": "org.example",
                                    "artifactId": "vulnlog", "version": "1.2.3"})
        logger = classes["org/example/vulnlog/Logger.class"]
        self.assertEqual(logger.name, "org/example/vulnlog/Logger")
        self.assertIn("log", [m[0] for m in logger.methods])
        self.assertIn("vulnlog: ", logger.strings)


class TestFingerprintInvariance(unittest.TestCase):
    def _fingerprints(self, jar):
        classes, _ = shaded_jar.read_jar(os.path.join(FIX, jar))
        return sorted(shaded_jar.fingerprint(cf) for cf in classes.values())

    def test_package_relocation_same_fingerprint(self):
        self.assertEqual(self._fingerprints("original.jar"),
                         self._fingerprints("shaded.jar"))

    def test_class_rename_same_fingerprint(self):
        self.assertEqual(self._fingerprints("original.jar"),
                         self._fingerprints("renamed.jar"))


class TestScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = shaded_jar.index_jar(os.path.join(FIX, "original.jar"))

    def test_shaded_detected_with_identity(self):
        result = shaded_jar.scan_jar(os.path.join(FIX, "shaded.jar"), self.db)
        self.assertEqual(result["verdict"], "ORIGIN DETECTED")
        self.assertEqual(result["identity"]["artifactId"], "vulnlog")
        self.assertEqual(result["identity"]["version"], "1.2.3")
        self.assertEqual(result["matched_classes"], 3)
        self.assertEqual(result["known_classes"], 3)
        self.assertTrue(all(m["exact_fingerprint"] for m in result["matches"]))
        self.assertTrue(all(m["score"] == 1.0 for m in result["matches"]))

    def test_renamed_detected(self):
        result = shaded_jar.scan_jar(os.path.join(FIX, "renamed.jar"), self.db)
        self.assertEqual(result["verdict"], "ORIGIN DETECTED")
        self.assertEqual(result["matched_classes"], 3)

    def test_unrelated_not_detected(self):
        result = shaded_jar.scan_jar(os.path.join(FIX, "unrelated.jar"), self.db)
        self.assertEqual(result["verdict"], "NO MATCH")
        self.assertEqual(result["matched_classes"], 0)


class TestBaselineGap(unittest.TestCase):
    def test_baseline_hits_original_misses_shaded(self):
        hit = shaded_jar.baseline_scan(os.path.join(FIX, "original.jar"),
                                       "org/example/vulnlog")
        miss = shaded_jar.baseline_scan(os.path.join(FIX, "shaded.jar"),
                                        "org/example/vulnlog")
        self.assertEqual(hit["verdict"], "DETECTED")
        self.assertEqual(miss["verdict"], "MISSED")
        self.assertIsNone(miss["metadata_identity"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
