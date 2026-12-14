import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cbom_bench.baseline import keywords
from cbom_bench.compare import compare_runs
from cbom_bench.evidence import evidence
from cbom_bench.generate import generate
from cbom_bench.score import score
from cbom_bench.verify import verify

SUITE = "python-hash-semantics-v1"
ROLES = ("uses", "imports", "mentions")


class Semantics(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "suite"
        self.manifest = generate(self.root, 42, SUITE)
        self.cases = self.manifest["cases"]
        self.files = {
            path: {key: case[key] for key in ("sha256", *ROLES)}
            for path, case in self.cases.items()
        }
        self.results = {"suite": SUITE, "files": self.files}

    def find(self, form, group="sha256"):
        return next(
            path
            for path, case in self.cases.items()
            if (case["group"], case["form"]) == (group, form)
        )

    def save(self):
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))

    def rewrite(self, path, text):
        (self.root / "sources" / path).write_text(text)
        self.cases[path]["sha256"] = hashlib.sha256(text.encode()).hexdigest()
        self.save()

    def test_matrix(self):
        self.assertEqual(self.manifest, generate(self.root.parent / "same", 42, SUITE))
        self.assertNotEqual(self.manifest, generate(self.root.parent / "other", 43, SUITE))
        self.assertEqual(len(verify(self.root)), 30)
        report = score(self.root, self.results)
        self.assertEqual(report["role_accuracy"], 1)
        self.assertEqual((report["pairs_correct"], report["pairs_total"]), (21, 21))
        self.assertEqual(
            [report["roles"][role]["tp"] for role in ROLES], [21, 12, 18]
        )
        # One algorithm can be both called and named in the same file.
        both = self.cases[self.find("call_same_string")]
        self.assertEqual(both["uses"], both["mentions"])

    def test_one_change_per_pair(self):
        sources = self.root / "sources"
        start = (sources / self.find("import_call")).read_text()
        after = (sources / self.find("import_only")).read_text()
        self.assertEqual(start.split("\n")[0], after.split("\n")[0])
        self.assertEqual(after.split("\n")[1], "result = None")
        call = (sources / self.find("call")).read_text()
        for form in ("call_string", "call_comment", "call_same_string"):
            self.assertTrue((sources / self.find(form)).read_text().startswith(call))

    def test_baseline_scores_only_the_role_it_claims(self):
        report = score(self.root, keywords(self.root / "sources", SUITE))
        self.assertEqual(report["scored_roles"], ["uses"])
        self.assertEqual(report["unscored_roles"], ["imports", "mentions"])
        usage = report["roles"]["uses"]
        self.assertEqual((usage["tp"], usage["fp"], usage["fn"]), (21, 24, 0))
        # Only adding a string that repeats the called name leaves it right.
        self.assertEqual((usage["pairs_correct"], usage["pairs_total"]), (3, 18))
        for total in ("exact_files", "role_accuracy", "pairs_correct"):
            self.assertIsNone(report[total])

    def test_silence_earns_no_pair_for_a_role_it_never_involves(self):
        report = score(self.root, self.results)
        self.assertEqual(
            [report["roles"][role]["pairs_total"] for role in ROLES], [18, 9, 15]
        )
        silent = {
            "suite": SUITE,
            "roles": ["uses"],
            "files": {
                path: {"sha256": row["sha256"], "uses": []}
                for path, row in self.files.items()
            },
        }
        usage = score(self.root, silent)["roles"]["uses"]
        # Turning a string into a comment involves no call in either file.
        self.assertEqual((usage["pairs_correct"], usage["exact_files"]), (0, 9))

    def test_roles_are_scored_separately(self):
        self.files[self.find("import_only")]["imports"] = []
        report = score(self.root, self.results)
        self.assertEqual(report["roles"]["uses"]["exact_files"], 30)
        self.assertEqual(report["roles"]["imports"]["fn"], 1)
        self.assertEqual(report["exact_files"], 29)
        self.assertEqual(report["pairs_correct"], 20)
        failed = next(p for p in report["pairs"] if not all(p["correct"].values()))
        self.assertEqual((failed["name"], failed["group"]), ("remove_call", "sha256"))
        self.assertEqual(
            failed["correct"], {"uses": True, "imports": False, "mentions": True}
        )

    def test_bad_truth(self):
        path = self.find("all_roles")
        for role in ROLES:
            original = self.cases[path][role]
            self.cases[path][role] = []
            self.save()
            with self.assertRaisesRegex(ValueError, "incorrect truth"):
                verify(self.root)
            self.cases[path][role] = original
        self.cases[path]["form"] = "call"
        self.save()
        with self.assertRaisesRegex(ValueError, "invalid scenario"):
            verify(self.root)

    def test_changed_source_with_matching_truth(self):
        sources = self.root / "sources"
        original = copy.deepcopy(self.manifest)
        texts = {path: (sources / path).read_text() for path in self.cases}
        comment = self.find("call_comment")
        string = self.find("call_string")
        mentioned = self.cases[comment]["mentions"][0]
        other = next(
            name
            for name in ("sha256", "sha384", "sha512")
            if name not in ("sha256", mentioned)
        )
        changes = [
            # The same roles in another scenario.
            (comment, texts[string], {}, "seed or case"),
            # A different decoy with the truth updated to match.
            (
                comment,
                texts[comment].replace(mentioned, other),
                {"mentions": [other]},
                "does not match the seed",
            ),
            # A renamed identifier.
            (
                self.find("import_only"),
                "from hashlib import sha256 as f_00000000\nresult = None\n",
                {},
                "identifier",
            ),
            # Text the closed language does not allow.
            (self.find("call"), texts[self.find("call")] + "print(result)\n", {}, ""),
            (self.find("comment"), "result = None\n# sha256\n", {}, ""),
        ]
        for path, text, truth, message in changes:
            with self.subTest(message=message, text=text):
                self.cases[path].update(truth)
                self.rewrite(path, text)
                with self.assertRaisesRegex(ValueError, message):
                    verify(self.root)
                self.manifest = copy.deepcopy(original)
                self.cases = self.manifest["cases"]
                (sources / path).write_text(texts[path])
                self.save()
        (sources / "extra.py").write_text("result = None\n")
        with self.assertRaisesRegex(ValueError, "source set"):
            verify(self.root)

    def test_invalid_submissions(self):
        path = self.find("call")
        for change in (
            {"suite": "python-hash-roles-v1"},
            {"roles": []},
            {"roles": ["uses", "uses"]},
            {"roles": ["executed"]},
            {"roles": ["uses"]},  # rows still carry the other roles
            {"extra": 1},
        ):
            with self.assertRaises(ValueError):
                score(self.root, {**self.results, **change})
        for key, value in (("uses", ["md5"]), ("imports", None), ("sha256", "stale")):
            bad = {**self.files, path: {**self.files[path], key: value}}
            with self.assertRaises(ValueError):
                score(self.root, {"suite": SUITE, "files": bad})
        with self.assertRaises(ValueError):
            score(self.root, self.files)

    def test_compare_needs_the_same_scored_roles(self):
        usage_only = keywords(self.root / "sources", SUITE)
        with self.assertRaisesRegex(ValueError, "scored roles"):
            compare_runs(self.root, {"All": self.results, "Usage": usage_only})
        exact = {
            "suite": SUITE,
            "roles": ["uses"],
            "files": {
                path: {"sha256": row["sha256"], "uses": row["uses"]}
                for path, row in self.files.items()
            },
        }
        result = compare_runs(self.root, {"Keywords": usage_only, "Exact": exact})
        changes = result["runs"][1]["changes"]
        self.assertEqual((len(changes["fixed"]), len(changes["new"])), (24, 0))

    def test_evidence(self):
        result = evidence(self.root)
        self.assertEqual(
            result["coverage"]["imports"], {"positive": 12, "negative": 78, "unknown": 0}
        )
        self.assertEqual(result["coverage"]["executed"]["unknown"], 90)
        self.assertTrue(
            all(
                record["verifier"] == "cbom_bench.suites.semantics.verify.inspect"
                for record in result["records"]
                if record["role"] != "executed"
            )
        )


if __name__ == "__main__":
    unittest.main()
