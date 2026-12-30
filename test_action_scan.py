import json
import os
import tempfile
import unittest

import action_scan

HERE = os.path.dirname(os.path.abspath(__file__))


class ActionScanTest(unittest.TestCase):
    def run_scan(self, jar, extra=None):
        tmp = tempfile.mkdtemp()
        report = os.path.join(tmp, "report.json")
        argv = ["--jar", jar, "--report", report] + (extra or [])
        code = action_scan.main(argv)
        with open(report) as fh:
            return code, json.load(fh)

    def test_fat_jar_detects_seven(self):
        jar = os.path.join(HERE, "production", "app", "target", "fatapp-1.0.jar")
        if not os.path.isfile(jar):
            self.skipTest("production fat jar not built")
        code, report = self.run_scan(jar)
        self.assertEqual(code, 0)
        names = {d["library"] for d in report["detected"]}
        self.assertIn("org.apache.logging.log4j:log4j-core:2.14.1", names)
        self.assertGreaterEqual(len(names), 7)

    def test_fail_on_detect(self):
        jar = os.path.join(HERE, "production", "app", "target", "fatapp-1.0.jar")
        if not os.path.isfile(jar):
            self.skipTest("production fat jar not built")
        code, _ = self.run_scan(jar, ["--fail-on-detect"])
        self.assertEqual(code, 1)

    def test_missing_jar(self):
        code = action_scan.main(["--jar", "no-such.jar"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
