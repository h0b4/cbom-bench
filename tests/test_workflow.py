import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench import ROLES
from cbom_bench.adapters import hoba_rows, read_json, scan
from cbom_bench.baseline import keywords
from cbom_bench.compare import compare
from cbom_bench.generate import generate
from cbom_bench.report import report
from cbom_bench.workflow import run


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work / "suite"
        self.cases = generate(self.root, 42)["cases"]
        self.sources = self.root / "sources"
        self.claims = keywords(self.sources)

    def test_demo(self):
        dest = self.work / "demo"
        cmd = [sys.executable, "-m", "cbom_bench", "demo", str(dest)]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        self.assertIn("only in a comment", result.stdout)
        self.assertEqual(read_json(dest / "score.json")["fp"], 12)
        self.assertTrue((dest / "report.html").is_file())
        self.assertNotEqual(
            subprocess.run(cmd, capture_output=True, check=False).returncode, 0
        )

    def test_comparison_purpose_is_display_only(self):
        claims = self.work / "claims.json"
        claims.write_text(json.dumps(self.claims))
        output = self.work / "comparison.html"
        purpose = "Can the scanner ignore comments? </script><script>oops"
        cmd = [
            sys.executable,
            "-m",
            "cbom_bench",
            "compare",
            str(self.root),
            str(claims),
            str(claims),
            "--purpose",
            purpose,
        ]
        subprocess.run(cmd + ["-o", str(output)], check=True, capture_output=True)
        html = output.read_text(encoding="utf-8")
        self.assertNotIn("<script>oops", html)
        payload = json.loads(html.split("const data=", 1)[1].split(";\n", 1)[0])
        self.assertEqual(payload["purpose"], purpose)
        expected = compare(self.root, self.claims, self.claims)
        self.assertEqual(payload["reference"], "Before")
        self.assertEqual(
            [r["metrics"] for r in payload["runs"]],
            [expected["before"], expected["after"]],
        )
        invalid = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("requires an HTML output", invalid.stderr)

    def test_detached_adapter(self):
        def adapter(path):
            self.assertNotEqual(path, self.sources)
            self.assertEqual(list(path.parent.iterdir()), [path])
            self.assertEqual({p.name for p in path.iterdir()}, set(self.cases))
            return {k: {"uses": v["uses"]} for k, v in keywords(path).items()}

        self.assertEqual(scan(self.sources, adapter), self.claims)
        with self.assertRaisesRegex(ValueError, "confirm every"):
            scan(self.sources, lambda path: {})
        with self.assertRaisesRegex(ValueError, "incomplete"):
            scan(self.sources, lambda path: {p: {} for p in self.cases})

        def tamper(path):
            rows = adapter(path)
            next(path.iterdir()).write_text("changed")
            return rows

        with self.assertRaisesRegex(ValueError, "changed"):
            scan(self.sources, tamper)

    def test_hoba_contract(self):
        result = {
            "tool": "hoba-sec",
            "stats": {"files_scanned": 2, "files_skipped": {}, "chunks_failed": 0},
            "files": [{"file": "a.py"}, {"file": "b.py"}],
            "occurrences": [
                {"file": "a.py", "tag": "sha2", "detail": {"algorithm": "SHA-384"}}
            ]
            * 2,
        }
        self.assertEqual(
            hoba_rows(result), {"a.py": {"uses": ["sha384"]}, "b.py": {"uses": []}}
        )
        for change in (
            {"chunks_failed": 1},
            {"files_skipped": {"error": 1}},
            {"files_scanned": 1},
        ):
            with self.assertRaises(ValueError):
                hoba_rows({**result, "stats": {**result["stats"], **change}})
        result["occurrences"][0]["detail"] = {}
        with self.assertRaisesRegex(ValueError, "unresolved"):
            hoba_rows(result)

    def test_scan_failure_has_no_score(self):
        output = self.work / "failed"
        with (
            patch(
                "cbom_bench.adapters.subprocess.run",
                side_effect=subprocess.CalledProcessError(1, "hoba"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            run(self.root, "hoba", output)
        self.assertFalse((output / "claims.json").exists())
        self.assertFalse((output / "score.json").exists())

    def test_changes_even_when_totals_tie(self):
        after = copy.deepcopy(self.claims)
        unused = next(k for k, v in self.cases.items() if v["form"] == "unused")
        direct = next(k for k, v in self.cases.items() if v["form"] == "direct")
        after[unused]["uses"] = []
        after[direct]["uses"] = []
        delta = compare(self.root, self.claims, after)
        self.assertEqual(delta["fixed"][0]["path"], unused)
        self.assertEqual(delta["new"][0]["path"], direct)
        self.assertEqual(len(delta["unchanged"]), 11)
        self.assertEqual(delta["before"]["exact_files"], delta["after"]["exact_files"])
        after[direct]["sha256"] = "stale"
        with self.assertRaisesRegex(ValueError, "stale"):
            compare(self.root, self.claims, after)

    def test_roles_and_portable_report(self):
        root = self.work / "roles"
        cases = generate(root, 19, ROLES)["cases"]
        before = keywords(root / "sources", ROLES)
        after = copy.deepcopy(before)
        name = next(iter(cases))
        after["files"][name]["mentions"] = cases[name]["mentions"]
        self.assertEqual(compare(root, before, after)["fixed"][0]["role"], "mentions")
        out = self.work / "roles.html"
        report(root, after, out, "</script><script>oops", before, "a")
        html = out.read_text()
        self.assertNotIn("<script>oops", html)
        self.assertNotIn("__DATA__", html)
        self.assertIn("inspect_roles", html)
        with self.assertRaises(FileExistsError):
            report(root, before, out, "again")
        with self.assertRaises(ValueError):
            compare(root, before, self.claims)
