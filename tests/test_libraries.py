import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench.baseline import keywords
from cbom_bench.evidence import evidence
from cbom_bench.generate import generate
from cbom_bench.score import score
from cbom_bench.suites.libraries import verify as verifier
from cbom_bench.verify import verify

SUITE = "python-hash-libraries-v1"
ALGORITHMS = ("md5", "sha1", "sha256", "sha384", "sha512")


class Libraries(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "suite"
        self.sources = self.root / "sources"
        self.manifest = generate(self.root, 42, SUITE)
        self.cases = self.manifest["cases"]
        self.files = {
            path: {"sha256": case["sha256"], "uses": case["uses"]}
            for path, case in self.cases.items()
        }
        self.results = {"suite": SUITE, "files": self.files}

    def find(self, form, group="sha256"):
        return next(
            path for path, case in self.cases.items()
            if (case["group"], case["form"]) == (group, form)
        )

    def save(self):
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))

    def test_matrix(self):
        self.assertEqual(self.manifest, generate(self.root.parent / "same", 42, SUITE))
        other = self.root.parent / "other"
        generate(other, 43, SUITE)
        self.assertNotEqual(set(self.cases), set(verify(other)))
        self.assertEqual(
            sorted((self.sources / name).read_bytes() for name in self.cases),
            sorted(path.read_bytes() for path in (other / "sources").iterdir()),
        )
        self.assertEqual(len(verify(self.root)), 25)
        report = score(self.root, self.results)
        self.assertEqual(report["exact_files"], 25)
        self.assertEqual(report["role_accuracy"], 1)
        self.assertEqual((report["pairs_correct"], report["pairs_total"]), (20, 20))
        usage = report["roles"]["uses"]
        self.assertEqual((usage["tp"], usage["tn"], usage["fp"], usage["fn"]), (15, 110, 0, 0))

    def test_one_change_per_pair(self):
        expected_pairs = set()
        for name in ALGORITHMS:
            direct = self.find("hashlib_call", name)
            by_name = self.find("hashlib_new", name)
            pyca = self.find("pyca_call", name)
            source = (self.sources / direct).read_text()
            self.assertEqual(source, f'import hashlib\nresult = hashlib.{name}(b"abc").hexdigest()\n')
            self.assertEqual(
                (self.sources / by_name).read_text(),
                source.replace(f".{name}(", f'.new("{name}", '),
            )
            self.assertEqual(
                (self.sources / pyca).read_text(),
                "from cryptography.hazmat.primitives import hashes\n"
                f"digest = hashes.Hash(hashes.{name.upper()}())\n"
                'digest.update(b"abc")\nresult = digest.finalize().hex()\n',
            )
            expected_pairs.add(("change_library", name, direct, pyca))
            expected_pairs.add(("name_as_string", name, direct, by_name))
            self.assertEqual([self.cases[p]["uses"] for p in (direct, by_name, pyca)], [[name]] * 3)
            for library, start in (("hashlib", direct), ("pyca", pyca)):
                control = self.find(library + "_comment", name)
                binding, *body = (self.sources / start).read_text().splitlines()
                self.assertEqual(
                    (self.sources / control).read_text().splitlines(),
                    [binding, *("# " + line for line in body), "result = None"],
                )
                self.assertEqual(self.cases[control]["uses"], [])
                expected_pairs.add(("comment_out_" + library, name, start, control))
        self.assertEqual(
            {(p["name"], p["group"], *p["paths"]) for p in verifier.pairs(self.cases)},
            expected_pairs,
        )

    def test_baseline(self):
        # It recognises only the three SHA-2 names in all five forms, including
        # comments. Both controls are exact for MD5 and SHA-1, whose calls it misses.
        report = score(self.root, keywords(self.sources, SUITE))
        usage = report["roles"]["uses"]
        self.assertEqual((usage["tp"], usage["fp"], usage["fn"]), (9, 6, 6))
        self.assertEqual((usage["precision"], usage["recall"]), (0.6, 0.6))
        self.assertEqual((report["exact_files"], report["pairs_correct"]), (13, 6))

    def test_wrong_truth_and_scenario(self):
        path = self.find("hashlib_call")
        self.cases[path]["uses"] = []
        self.save()
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            verify(self.root)
        self.cases[path].update(uses=["sha256"], form="hashlib_new")
        self.save()
        with self.assertRaisesRegex(ValueError, "invalid scenario"):
            verify(self.root)

    def test_tampered_source_with_updated_digest_and_truth(self):
        mismatch = "seed or case mismatch"
        unsupported = "unsupported library fixture"
        for form, before, after, uses, message in (
            ("pyca_call", "SHA256", "SHA384", ["sha384"], mismatch),
            ("hashlib_new", '"sha256"', '"md5"', ["md5"], mismatch),
            ("hashlib_call", "sha256", "sha512", ["sha512"], mismatch),
            ("pyca_comment", "# digest =", "digest =", ["sha256"], unsupported),
            ("hashlib_comment", "import hashlib\n", "", [], unsupported),
            ("pyca_comment", "SHA256", "SHA1", [], mismatch),
            ("hashlib_call", ".hexdigest()", ".hexdigest()\nprint(result)", ["sha256"], unsupported),
            ("hashlib_new", "abc", "abd", ["sha256"], unsupported),
            ("pyca_call", "digest.update", "digest. update", ["sha256"], unsupported),
        ):
            with self.subTest(form=form, change=after):
                path = self.find(form)
                file = self.sources / path
                original = file.read_text()
                case = self.cases[path].copy()
                data = original.replace(before, after).encode()
                self.assertNotEqual(data, original.encode())
                file.write_bytes(data)
                self.cases[path].update(sha256=hashlib.sha256(data).hexdigest(), uses=uses)
                self.save()
                with self.assertRaisesRegex(ValueError, message):
                    verify(self.root)
                file.write_text(original)
                self.cases[path] = case
                self.save()

    def test_missing_case_even_with_updated_manifest(self):
        path = self.find("hashlib_comment")
        (self.sources / path).unlink()
        del self.cases[path]
        self.save()
        with self.assertRaisesRegex(ValueError, "incomplete suite"):
            verify(self.root)

    def test_digest_vectors(self):
        for name in ALGORITHMS:
            with self.subTest(name=name), patch.dict(verifier.DIGESTS, {name: "bad"}):
                with self.assertRaisesRegex(ValueError, "digest vector mismatch"):
                    verify(self.root)

    def test_invalid_submissions(self):
        path = self.find("pyca_call")
        for change in (
            {"suite": "python-hash-v1"},
            {"roles": []},
            {"roles": ["uses", "uses"]},
            {"roles": ["executed"]},
            {"files": {k: v for k, v in self.files.items() if k != path}},
            {"extra": True},
        ):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                score(self.root, {**self.results, **change})
        for change in (
            {"uses": ["sha224"]}, {"uses": ["md5", "md5"]}, {"uses": None},
            {"mentions": []}, {"sha256": "stale"},
        ):
            files = {**self.files, path: {**self.files[path], **change}}
            with self.subTest(change=change), self.assertRaises(ValueError):
                score(self.root, {"suite": SUITE, "files": files})
        with self.assertRaises(ValueError):
            score(self.root, self.files)

    def test_evidence(self):
        result = evidence(self.root)
        self.assertEqual(
            result["coverage"]["uses"], {"positive": 15, "negative": 110, "unknown": 0}
        )
        self.assertEqual(result["coverage"]["executed"]["unknown"], 125)
        records = [r for r in result["records"] if r["role"] == "uses"]
        self.assertEqual(len(records), 125)
        for record in records:
            self.assertEqual(record["verifier"], "cbom_bench.suites.libraries.verify.inspect")
            self.assertEqual(record["sha256"], self.cases[record["path"]]["sha256"])


if __name__ == "__main__":
    unittest.main()
