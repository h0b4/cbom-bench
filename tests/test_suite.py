import hashlib
import json
import subprocess
import sys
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

    def rewrite(self, group, form, text):
        path = next(
            p for p, c in self.cases.items() if (c["group"], c["form"]) == (group, form)
        )
        (self.root / "sources" / path).write_text(text)
        self.cases[path]["sha256"] = hashlib.sha256(text.encode()).hexdigest()
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))

    def test_scenario_must_match_its_label_even_with_correct_usage(self):
        # Every replacement keeps the verified usage and updates the digest.
        direct = 'import hashlib\nresult = hashlib.sha256(b"abc").hexdigest()\n'
        comment = '# hashlib.{}(b"abc").hexdigest()\n'
        original = {
            path: (self.root / "sources" / path).read_text() for path in self.cases
        }
        for form, text in [
            ("mixed", direct),
            ("mixed", direct + comment.format("sha256")),
            ("mixed", direct + comment.format("md5")),
            ("alias", direct),
            ("wrapper", direct),
            ("alias", 'from hashlib import sha256 as other\nresult = other(b"abc").hexdigest()\n'),
            ("comment", "result = None\n"),
            ("comment", comment.format("sha512") + "result = None\n"),
            ("string", 'result = "hashlib.sha512"\n'),
            ("unused", "from hashlib import sha512 as zz\nresult = None\n"),
            ("removed", "import hashlib\nresult = None\n" + comment.format("sha256")),
        ]:
            with self.subTest(form=form, text=text):
                self.rewrite("sha256", form, text)
                with self.assertRaisesRegex(ValueError, "invalid scenario"):
                    verify(self.root)
                for path, source in original.items():
                    case = self.cases[path]
                    (self.root / "sources" / path).write_text(source)
                    case["sha256"] = hashlib.sha256(source.encode()).hexdigest()
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        self.assertEqual(len(verify(self.root)), 24)

    def test_decoy_must_be_the_one_the_seed_chose(self):
        path = next(p for p, c in self.cases.items() if c["form"] == "mixed")
        file = self.root / "sources" / path
        call, decoy = file.read_text().strip().split("\n")[1:]
        called = self.cases[path]["group"]
        shown = next(name for name in ("sha256", "sha384", "sha512") if name in decoy)
        other = next(
            name for name in ("sha256", "sha384", "sha512") if name not in (called, shown)
        )
        self.rewrite(called, "mixed", file.read_text().replace(decoy, decoy.replace(shown, other)))
        with self.assertRaisesRegex(ValueError, "decoy does not match the seed"):
            verify(self.root)

    def test_manifest_and_rows_carry_nothing_extra(self):
        text = (self.root / "manifest.json").read_text()
        path = next(iter(self.cases))
        for change in (
            lambda m: m.update(note="extra"),
            lambda m: m["cases"][path].update(status="ok"),
            lambda m: m.update(cases=[]),
        ):
            manifest = json.loads(text)
            change(manifest)
            (self.root / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "invalid"):
                verify(self.root)
        (self.root / "manifest.json").write_text(text.replace('"seed": 42', '"seed": 7, "seed": 42'))
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            verify(self.root)
        (self.root / "manifest.json").write_text(text)
        self.assertEqual(len(verify(self.root)), 24)
        # A row that reports its own failure is not an empty result.
        self.results[path]["status"] = "failed"
        with self.assertRaisesRegex(ValueError, "invalid row"):
            score(self.root, self.results)

    def test_links_and_empty_directories_are_refused(self):
        sources = self.root / "sources"
        moved = self.root.parent / "elsewhere"
        sources.rename(moved)
        sources.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "sources directory"):
            verify(self.root)
        sources.unlink()
        moved.rename(sources)
        self.assertEqual(len(verify(self.root)), 24)
        semantics = self.root.parent / "semantics"
        generate(semantics, 42, "python-hash-semantics-v1")
        (semantics / "sources" / "extra.py").mkdir()
        with self.assertRaisesRegex(ValueError, "unexpected input"):
            verify(semantics)

    def test_reject_unsupported(self):
        for source in [
            "result = unknown()",
            "import os\nresult = None",
            "import hashlib\nresult = hashlib.sha256(b'xyz').hexdigest()",
            "import hashlib\nresult = hashlib.sha256(b'abc').hexdigest()\nprint(result)",
        ]:
            with self.assertRaises(ValueError):
                inspect_source(source)

    def test_sealed_seed_stays_in_the_manifest(self):
        root = self.root.parent / "sealed"
        cmd = [sys.executable, "-m", "cbom_bench", "generate", str(root), "--sealed"]
        shown = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(shown), {"files": 24, "sealed": True})
        seed = json.loads((root / "manifest.json").read_text())["seed"]
        self.assertGreater(seed, 2**64)
        self.assertEqual(len(verify(root)), 24)
        both = subprocess.run(cmd + ["--seed", "1"], capture_output=True)
        self.assertNotEqual(both.returncode, 0)

    def test_wrong_seed(self):
        self.manifest["seed"] += 1
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "seed"):
            verify(self.root)
