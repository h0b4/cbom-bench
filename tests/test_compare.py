import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench import ROLES
from cbom_bench.adapters import scan
from cbom_bench.baseline import keywords
from cbom_bench.compare import compare, compare_runs
from cbom_bench.generate import generate
from cbom_bench.report import report_runs
from cbom_bench.score import score
from cbom_bench.verify import verified_manifest
from examples.keywords_code_only import keywords_code_only


class RunComparison(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.root = self.work / "usage"
        generate(self.root, 42)
        sources = self.root / "sources"
        self.original = keywords(sources)
        self.revised = scan(sources, keywords_code_only)
        silent = {path: {**row, "uses": []} for path, row in self.original.items()}
        self.runs = {
            "Keywords v1": self.original,
            "Keywords v2": self.revised,
            "Silent": silent,
        }

    def test_same_scores_and_changes_for_any_reference(self):
        for reference, original in self.runs.items():
            with self.subTest(reference=reference):
                with patch(
                    "cbom_bench.compare.verified_manifest", wraps=verified_manifest
                ) as verify:
                    result = compare_runs(self.root, self.runs, reference)
                    verify.assert_called_once_with(self.root)
                self.assertEqual(result["reference"], reference)
                self.assertEqual(
                    [run["label"] for run in result["runs"]], list(self.runs)
                )
                for row in result["runs"]:
                    other = self.runs[row["label"]]
                    self.assertEqual(row["metrics"], score(self.root, other))
                    if row["label"] == reference:
                        self.assertIsNone(row["changes"])
                    else:
                        pair = compare(self.root, original, other)
                        self.assertEqual(
                            row["changes"],
                            {k: pair[k] for k in ("fixed", "new", "unchanged")},
                        )

    def test_version_change_and_another_scanner(self):
        result = compare_runs(self.root, self.runs)
        self.assertEqual(result["reference"], "Keywords v1")
        _, revised, silent = result["runs"]
        self.assertEqual(revised["metrics"]["tp"], 12)
        self.assertEqual(
            [len(revised["changes"][k]) for k in ("fixed", "new", "unchanged")],
            [9, 0, 3],
        )
        self.assertEqual(
            {e["form"] for e in revised["changes"]["unchanged"]}, {"unused"}
        )
        self.assertIsNone(silent["metrics"]["precision"])
        self.assertEqual(len(silent["changes"]["fixed"]), 12)
        self.assertEqual(len(silent["changes"]["new"]), 12)

    def test_roles_are_separate_even_for_the_same_algorithm_and_file(self):
        root = self.work / "roles"
        cases = generate(root, 42, ROLES)["cases"]
        path = next(p for p, c in cases.items() if c["uses"] == c["mentions"])
        original = keywords(root / "sources", ROLES)
        changed = copy.deepcopy(original)
        changed["files"][path].update(uses=[], mentions=cases[path]["mentions"])
        runs = {"copy": original, "previous": original, "current": changed}
        result = compare_runs(root, runs, "previous")
        same, _, current = result["runs"]
        self.assertEqual(same["changes"]["new"], [])
        self.assertEqual(same["changes"]["fixed"], [])
        self.assertEqual([e["role"] for e in current["changes"]["fixed"]], ["mentions"])
        self.assertEqual([e["role"] for e in current["changes"]["new"]], ["uses"])
        self.assertEqual(
            current["metrics"]["exact_files"], same["metrics"]["exact_files"]
        )

    def test_bad_run_stops_entire_report(self):
        out = self.work / "bad.html"
        path = next(iter(self.revised))
        self.revised[path]["sha256"] = "bad"
        with self.assertRaisesRegex(ValueError, "Keywords v2: stale result"):
            report_runs(self.root, self.runs, out)
        self.assertFalse(out.exists())
        del self.revised[path]
        with self.assertRaisesRegex(ValueError, "Keywords v2: expected exactly"):
            compare_runs(self.root, self.runs)

    def test_named_cli_and_report_keep_order_and_reference(self):
        cmd = [sys.executable, "-m", "cbom_bench", "compare", str(self.root)]
        for i, (label, claims) in enumerate(self.runs.items()):
            path = self.work / f"input={i}.json"
            path.write_text(json.dumps(claims))
            cmd.extend(["--run", f"{label}={path}"])
        cmd.extend(["--reference", "Keywords v2"])
        raw = subprocess.run(cmd, capture_output=True, check=True)
        self.assertEqual(
            json.loads(raw.stdout), compare_runs(self.root, self.runs, "Keywords v2")
        )
        out = self.work / "comparison.html"
        subprocess.run([*cmd, "-o", str(out)], capture_output=True, check=True)
        data = json.loads(out.read_text().split("const data=", 1)[1].split(";\n", 1)[0])
        self.assertEqual(data["reference"], "Keywords v2")
        self.assertEqual([run["label"] for run in data["runs"]], list(self.runs))
        for case in data["cases"]:
            self.assertEqual(
                case["claims"], [claims[case["path"]] for claims in self.runs.values()]
            )

    def test_cli_rejects_ambiguous_inputs(self):
        path = self.work / "input.json"
        path.write_text(json.dumps(self.original))
        cmd = [
            sys.executable,
            "-m",
            "cbom_bench",
            "compare",
            str(self.root),
            "--run",
            f"A={path}",
        ]
        for extra, message in [
            ([], "at least two"),
            (["--run", f"A={path}"], "duplicate"),
            (["--run", f"={path}"], "empty"),
            (["--run", "B"], "NAME=PATH"),
            (["--run", f"B={path}", "--reference", "C"], "unknown reference"),
            (["--label", "x"], "without positional"),
        ]:
            with self.subTest(extra=extra):
                result = subprocess.run(
                    cmd + extra, capture_output=True, text=True, check=False
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)
