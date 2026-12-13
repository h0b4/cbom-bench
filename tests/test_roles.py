import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cbom_bench import ROLES
from cbom_bench.generate import generate
from cbom_bench.score import keywords, score
from cbom_bench.verify import verify


class Roles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "roles"
        self.manifest = generate(self.root, 42, ROLES)
        self.cases = self.manifest["cases"]
        self.files = {
            path: {key: case[key] for key in ("sha256", "uses", "mentions")}
            for path, case in self.cases.items()
        }
        self.results = {"suite": ROLES, "files": self.files}
        self.path = self.find("sha256", "sha512")

    def find(self, comment, call):
        return next(
            p for p, c in self.cases.items()
            if c["group"] == comment and c["form"] == call
        )

    def save(self):
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))

    def test_matrix(self):
        self.assertEqual(self.manifest, generate(self.root.parent / "same", 42, ROLES))
        self.assertEqual(len(verify(self.root)), 9)
        sources = self.root / "sources"
        before = (sources / self.find("sha256", "sha256")).read_bytes()
        after = (sources / self.path).read_bytes()
        self.assertEqual(after, before.replace(b"sha256", b"sha512", 1))
        self.assertIn(b"# hashlib.sha256", after)
        report = score(self.root, self.results)
        self.assertEqual(report["role_accuracy"], 1)
        self.assertEqual(report["pairs_correct"], 6)

    def test_baseline(self):
        report = score(self.root, keywords(self.root / "sources", ROLES))
        self.assertEqual(report["usage"]["precision"], 0.6)
        self.assertEqual(report["usage"]["recall"], 1)
        self.assertEqual(report["mentions"]["fn"], 9)
        self.assertEqual(report["pairs_correct"], 0)
        self.assertEqual(report["role_accuracy"], 0)

    def test_both_endpoints_required(self):
        self.files[self.path]["mentions"] = []
        report = score(self.root, self.results)
        self.assertEqual(report["usage"]["exact_files"], 9)
        self.assertEqual(report["role_accuracy"], 8 / 9)
        self.assertEqual(report["pairs_correct"], 5)
        self.files[self.find("sha384", "sha384")]["uses"] = []
        self.assertEqual(score(self.root, self.results)["pairs_correct"], 3)

    def test_bad_truth(self):
        case = self.cases[self.path]
        for role, wrong in (("mentions", ["sha512"]), ("uses", ["sha256"])):
            original = case[role]
            case[role] = wrong
            self.save()
            with self.assertRaisesRegex(ValueError, "incorrect truth"):
                verify(self.root)
            case[role] = original

    def test_changed_comment_and_matching_truth(self):
        file = self.root / "sources" / self.path
        data = file.read_bytes().replace(b"sha256", b"sha384")
        file.write_bytes(data)
        case = self.cases[self.path]
        case["sha256"] = hashlib.sha256(data).hexdigest()
        case["mentions"] = ["sha384"]
        self.save()
        with self.assertRaisesRegex(ValueError, "invalid pair"):
            verify(self.root)

    def test_invalid_submission(self):
        row = self.files[self.path]
        for wrong in (None, ["sha256"] * 2, ["unknown"]):
            row["mentions"] = wrong
            with self.assertRaises(ValueError):
                score(self.root, self.results)
        del row["mentions"]
        with self.assertRaises(ValueError):
            score(self.root, self.results)
        with self.assertRaises(ValueError):
            score(self.root, keywords(self.root / "sources"))
        del self.files[self.path]
        with self.assertRaises(ValueError):
            score(self.root, self.results)
