import json
import tempfile
import unittest
from pathlib import Path

from cbom_bench import ROLES, USAGE
from cbom_bench.evidence import evidence
from cbom_bench.generate import generate


class Evidence(unittest.TestCase):
    def test_coverage_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            for suite, positives, negatives in [(USAGE, 12, 60), (ROLES, 9, 18)]:
                root = Path(tmp) / suite
                cases = generate(root, 17, suite)["cases"]
                report = evidence(root)
                self.assertEqual(report["seed"], 17)
                self.assertEqual(report, evidence(root))
                coverage = report["coverage"]
                counts = {"positive": positives, "negative": negatives, "unknown": 0}
                self.assertEqual(coverage["uses"], counts)
                if suite == ROLES:
                    self.assertEqual(coverage["mentions"], counts)
                else:
                    self.assertNotIn("mentions", coverage)
                self.assertEqual(coverage["executed"]["unknown"], len(cases) * 3)
                for row in report["records"]:
                    case = cases[row["path"]]
                    self.assertEqual(row["sha256"], case["sha256"])
                    if row["role"] == "executed":
                        self.assertIsNone(row["verifier"])
                        self.assertEqual(row["status"], "unknown")
                    else:
                        self.assertTrue(row["verifier"])
                        present = row["algorithm"] in case[row["role"]]
                        self.assertEqual(row["status"], "positive" if present else "negative")

    def test_rejects_unverified_truth(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "roles"
            manifest = generate(root, 42, ROLES)
            next(iter(manifest["cases"].values()))["mentions"] = []
            (root / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "incorrect truth"):
                evidence(root)
