import hashlib
import io
import json
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cbom_bench import ROLES, SUITES, suites
from cbom_bench.baseline import keywords
from cbom_bench.compare import compare_runs
from cbom_bench.generate import generate
from cbom_bench.report import display, report, report_runs
from cbom_bench.score import score
from cbom_bench.workflow import run

SUITE = "python-hash-semantics-v1"
EVERY = ["uses", "imports", "mentions"]
HOSTILE = "</script><script>oops"


def embedded(page):
    """The payload exactly as the page script receives it."""
    html = page.read_text(encoding="utf-8")
    return json.loads(html.split("const data=", 1)[1].split(";\n", 1)[0]), html


class Registered(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work / "suite"
        self.cases = generate(self.root, 42, SUITE)["cases"]
        self.exact = {
            "suite": SUITE,
            "files": {
                path: {key: case[key] for key in ("sha256", *EVERY)}
                for path, case in self.cases.items()
            },
        }
        self.baseline = keywords(self.root / "sources", SUITE)

    def test_every_role(self):
        out = self.work / "exact.html"
        report(self.root, self.exact, out, "Exact answers")
        data, html = embedded(out)
        self.assertNotIn("__DATA__", html)
        self.assertEqual(data["suite"], SUITE)
        self.assertEqual(data["title"], "Hash calls, imports and mentions")
        self.assertTrue(data["question"].endswith("?"))
        self.assertEqual(data["roles"], EVERY)
        self.assertEqual((data["scored_roles"], data["unscored_roles"]), (EVERY, []))
        self.assertEqual(
            data["names"], {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
        )
        # Only a project suite names a unit and traits. A file suite keeps its forms.
        self.assertNotIn("unit", data)
        self.assertNotIn("traits", data)
        self.assertEqual(data["verifier"], "cbom_bench.suites.semantics.verify.inspect")
        self.assertEqual(data["pairs"], suites.part(SUITE, "verify").pairs(self.cases))
        self.assertEqual(len(data["pairs"]), 21)
        for pair in data["pairs"]:
            self.assertEqual(set(pair), {"name", "group", "paths"})
            self.assertLessEqual(set(pair["paths"]), set(self.cases))
        self.assertEqual({case["path"] for case in data["cases"]}, set(self.cases))
        for case in data["cases"]:
            self.assertEqual(
                set(case),
                {"path", "group", "form", "sha256", "source", "verified", "claims"},
            )
            truth = self.cases[case["path"]]
            self.assertEqual(case["source"], (self.root / "sources" / case["path"]).read_text())
            self.assertEqual((case["group"], case["form"]), (truth["group"], truth["form"]))
            self.assertEqual(case["verified"], {role: truth[role] for role in EVERY})
            self.assertEqual(case["claims"], [self.exact["files"][case["path"]]])
        (only,) = data["runs"]
        self.assertEqual(only["label"], "Exact answers")
        self.assertEqual(only["metrics"], score(self.root, self.exact))
        self.assertEqual(only["errors"], [])
        self.assertEqual(only["metrics"]["pairs_correct"], 21)

    def test_unclaimed_roles_stay_unscored(self):
        out = self.work / "keywords.html"
        report(self.root, self.baseline, out, "Keyword baseline")
        data, _ = embedded(out)
        self.assertEqual(data["roles"], EVERY)
        self.assertEqual(data["scored_roles"], ["uses"])
        self.assertEqual(data["unscored_roles"], ["imports", "mentions"])
        metrics = data["runs"][0]["metrics"]
        self.assertEqual(list(metrics["roles"]), ["uses"])
        # A missing role is absent, never an empty claim or a zero total.
        for total in ("exact_files", "role_accuracy", "pairs_correct"):
            self.assertIsNone(metrics[total])
        self.assertEqual(metrics["roles"]["uses"]["pairs_correct"], 3)
        for pair in metrics["pairs"]:
            self.assertEqual(list(pair["correct"]), ["uses"])
        for case in data["cases"]:
            self.assertEqual(set(case["claims"][0]), {"sha256", "uses"})
            self.assertEqual(set(case["verified"]), set(EVERY))
        errors = data["runs"][0]["errors"]
        self.assertEqual(len(errors), 24)
        self.assertEqual({error["role"] for error in errors}, {"uses"})

    def test_comparison_of_two_runs(self):
        fewer = json.loads(json.dumps(self.baseline))
        for path, case in self.cases.items():
            fewer["files"][path]["uses"] = case["uses"]
        runs = {"Keywords": self.baseline, "Usage only": fewer}
        out = self.work / "compare.html"
        result = report_runs(self.root, runs, out, "Usage only", purpose="Which run is exact?")
        self.assertEqual(result, compare_runs(self.root, runs, "Usage only"))
        data, _ = embedded(out)
        self.assertEqual(data["reference"], "Usage only")
        self.assertEqual(data["purpose"], "Which run is exact?")
        self.assertEqual([entry["label"] for entry in data["runs"]], list(runs))
        self.assertEqual([len(entry["errors"]) for entry in data["runs"]], [24, 0])
        self.assertEqual(data["scored_roles"], ["uses"])
        for case in data["cases"]:
            self.assertEqual(
                case["claims"], [claims["files"][case["path"]] for claims in runs.values()]
            )
        with self.assertRaises(FileExistsError):
            report_runs(self.root, runs, out)
        # Runs that claim different roles have no shared errors to subtract.
        mixed = self.work / "mixed.html"
        with self.assertRaisesRegex(ValueError, "scored roles"):
            report_runs(self.root, {"Keywords": self.baseline, "Exact": self.exact}, mixed)
        self.assertFalse(mixed.exists())

    def test_labels_stay_inert(self):
        out = self.work / "hostile.html"
        report(self.root, self.exact, out, HOSTILE, self.exact, "a", purpose=HOSTILE)
        data, html = embedded(out)
        self.assertNotIn("<script>oops", html)
        self.assertEqual((html.count("<script>"), html.count("</script>")), (1, 1))
        self.assertEqual([entry["label"] for entry in data["runs"]], ["a", HOSTILE])
        self.assertEqual(data["purpose"], HOSTILE)

    def test_run_writes_the_explorer(self):
        out = self.work / "run"
        with redirect_stdout(io.StringIO()) as printed:
            run(self.root, "cbom_bench.baseline", {}, out)
        self.assertIn(f"Explore {out / 'report.html'}", printed.getvalue())
        data, _ = embedded(out / "report.html")
        self.assertEqual((data["suite"], data["scored_roles"]), (SUITE, ["uses"]))
        self.assertEqual(data["runs"][0]["metrics"], json.loads((out / "score.json").read_text()))


class Projects(unittest.TestCase):
    """A suite this repository does not ship. Its paths, roles and names are its own."""

    ID = "report-projects-v1"
    TRUTH = {
        "3fa9/app.py": {"group": "md5", "form": "caller", "uses": ["md5"], "provides": []},
        "3fa9/m_1c2d.py": {"group": "md5", "form": "helper", "uses": [], "provides": ["md5"]},
        "77b0/app.py": {"group": "sha3_256", "form": "caller", "uses": [], "provides": []},
    }

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        package = types.ModuleType("cbom_bench.suites.projects")
        package.ID, package.ROLES = self.ID, ("uses", "provides")
        package.VOCABULARY = ("md5", "sha1", "sha3_256", "sha512_256")
        package.TITLE, package.QUESTION = "Calls across files", "Which file makes the call?"
        verify = types.ModuleType("cbom_bench.suites.projects.verify")
        verify.inspect = lambda seed, sources: {path: self.TRUTH[path] for path in sources}
        verify.pairs = lambda cases: [
            {"name": "move_call", "group": "md5", "paths": ["3fa9/app.py", "3fa9/m_1c2d.py"]}
        ]
        modules = {package.__name__: package, verify.__name__: verify}
        for context in (
            patch.dict(suites.PACKAGES, {self.ID: "projects"}),
            patch.dict(sys.modules, modules),
            patch("cbom_bench.verify.SUITES", (*SUITES, self.ID)),
        ):
            context.start()
            self.addCleanup(context.stop)
        cases = {}
        for path, truth in self.TRUTH.items():
            file = self.root / "sources" / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(f"# {path}\n")
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            cases[path] = {"sha256": digest, **truth}
        self.cases = cases
        (self.root / "manifest.json").write_text(
            json.dumps({"suite": self.ID, "seed": 1, "cases": cases})
        )

    def test_directories_roles_and_names_come_from_the_suite(self):
        claims = {
            "suite": self.ID,
            "roles": ["provides"],
            "files": {
                path: {"sha256": case["sha256"], "provides": ["sha512_256"]}
                for path, case in self.cases.items()
            },
        }
        out = self.root / "report.html"
        report(self.root, claims, out, "Guess")
        data, _ = embedded(out)
        self.assertEqual(data["roles"], ["uses", "provides"])
        self.assertEqual((data["scored_roles"], data["unscored_roles"]), (["provides"], ["uses"]))
        self.assertEqual(
            data["names"],
            {"md5": "MD5", "sha1": "SHA-1", "sha3_256": "SHA3-256", "sha512_256": "SHA-512/256"},
        )
        self.assertEqual(data["verifier"], "cbom_bench.suites.projects.verify.inspect")
        self.assertEqual(data["pairs"][0]["paths"], ["3fa9/app.py", "3fa9/m_1c2d.py"])
        self.assertEqual([case["path"] for case in data["cases"]], list(self.TRUTH))
        helper = data["cases"][1]
        self.assertEqual(helper["source"], "# 3fa9/m_1c2d.py\n")
        self.assertEqual(helper["verified"], {"uses": [], "provides": ["md5"]})
        self.assertEqual(helper["claims"], [claims["files"]["3fa9/m_1c2d.py"]])
        self.assertEqual(
            [
                (error["role"], error["error"], error["algorithm"])
                for error in data["runs"][0]["errors"]
                if error["path"] == "3fa9/m_1c2d.py"
            ],
            [("provides", "missing", "md5"), ("provides", "extra", "sha512_256")],
        )


class Originals(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_usage_payload_keeps_its_shape(self):
        root = self.work / "usage"
        generate(root, 42)
        claims = keywords(root / "sources")
        out = self.work / "usage.html"
        report(root, claims, out, "Keyword baseline", purpose=HOSTILE)
        data, html = embedded(out)
        self.assertNotIn("<script>oops", html)
        self.assertNotIn("__DATA__", html)
        self.assertEqual(
            set(data), {"suite", "seed", "cases", "reference", "purpose", "runs", "names"}
        )
        self.assertEqual(list(data["names"].values()), ["SHA-256", "SHA-384", "SHA-512"])
        for case in data["cases"]:
            self.assertEqual(
                set(case), {"sha256", "form", "group", "uses", "path", "source", "claims"}
            )
            self.assertEqual(case["claims"], [claims[case["path"]]])
        self.assertEqual(data["runs"][0]["metrics"], score(root, claims))
        self.assertEqual(data["runs"][0]["metrics"]["fp"], 12)

    def test_roles_payload_keeps_its_shape(self):
        root = self.work / "roles"
        generate(root, 42, ROLES)
        before = keywords(root / "sources", ROLES)
        out = self.work / "roles.html"
        report(root, before, out, HOSTILE, before, "a")
        data, html = embedded(out)
        self.assertNotIn("<script>oops", html)
        self.assertIn("inspect_roles", html)
        self.assertNotIn("roles", data)
        self.assertEqual([entry["label"] for entry in data["runs"]], ["a", HOSTILE])
        self.assertEqual(set(data["runs"][0]["metrics"]) >= {"usage", "mentions"}, True)
        for case in data["cases"]:
            self.assertEqual(set(case) >= {"uses", "mentions", "group", "form"}, True)
            self.assertEqual(case["claims"], [before["files"][case["path"]]] * 2)

    def test_display_names(self):
        for name, shown in {
            "sha256": "SHA-256",
            "sha1": "SHA-1",
            "md5": "MD5",
            "sha3_256": "SHA3-256",
            "sha512_256": "SHA-512/256",
            "blake2b": "BLAKE2B",
        }.items():
            self.assertEqual(display(name), shown)


if __name__ == "__main__":
    unittest.main()
