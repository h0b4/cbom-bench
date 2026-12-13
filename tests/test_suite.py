import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cbom_bench.generate import generate
from cbom_bench.score import keywords, score
from cbom_bench.verify import inspect_source, verify


class Suite(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "suite"
        self.manifest = generate(self.root, 42)
        self.cases = self.manifest["cases"]
        self.results = {
            p: {"sha256": c["sha256"], "uses": c["uses"]} for p, c in self.cases.items()
        }

    def test_reproducibility(self):
        self.assertEqual(self.manifest, generate(self.root.parent / "same", 42))
        self.assertNotEqual(self.manifest, generate(self.root.parent / "other", 43))
        with self.assertRaises(FileExistsError):
            generate(self.root, 42)

    def test_exact(self):
        report = score(self.root, self.results)
        self.assertEqual(
            (report["tp"], report["tn"], report["exact_files"]), (12, 60, 24)
        )
        self.assertEqual(list(report["pairs_correct"].values()), [3] * 4)

    def test_baseline(self):
        report = score(self.root, keywords(self.root / "sources"))
        self.assertEqual((report["tp"], report["fp"], report["fn"]), (12, 12, 0))
        self.assertEqual(report["pairs_correct"]["mixed"], 0)

    def test_silent(self):
        for row in self.results.values():
            row["uses"] = []
        report = score(self.root, self.results)
        self.assertIsNone(report["precision"])
        self.assertEqual(report["fn"], 12)
        self.assertEqual(sum(report["pairs_correct"].values()), 0)

    def test_bad_submissions(self):
        path = next(iter(self.results))
        for key, value in [
            ("uses", ["unknown"]),
            ("uses", ["sha256"] * 2),
            ("sha256", "stale"),
        ]:
            bad = {**self.results, path: {**self.results[path], key: value}}
            with self.assertRaises(ValueError):
                score(self.root, bad)
        del self.results[path]
        with self.assertRaises(ValueError):
            score(self.root, self.results)

    def test_corrupt_label(self):
        next(c for c in self.cases.values() if c["uses"])["uses"] = []
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            verify(self.root)

    def test_corrupt_source_even_with_updated_hash(self):
        path = next(p for p, c in self.cases.items() if c["uses"])
        data = b"result = None\n"
        (self.root / "sources" / path).write_bytes(data)
        with self.assertRaisesRegex(ValueError, "changed source"):
            verify(self.root)
        self.cases[path]["sha256"] = hashlib.sha256(data).hexdigest()
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            verify(self.root)

    def test_reject_unsupported(self):
        for source in [
            "result = unknown()",
            "import os\nresult = None",
            "import hashlib\nresult = hashlib.sha256(b'xyz').hexdigest()",
            "import hashlib\nresult = hashlib.sha256(b'abc').hexdigest()\nprint(result)",
        ]:
            with self.assertRaises(ValueError):
                inspect_source(source)

    def test_wrong_seed(self):
        self.manifest["seed"] += 1
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "seed"):
            verify(self.root)
