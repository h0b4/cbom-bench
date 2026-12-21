"""Small frozen campaigns, including interrupted and failed scans."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from html import escape
from pathlib import Path
from unittest.mock import patch

from cbom_bench import apps, campaign, league
from cbom_bench.inputs import digests, inventory, read_json, source_files
from cbom_bench.report import report
from cbom_bench.suites import jsapps, pyapps, pyrepo
from cbom_bench.verify import verified_manifest

SUITE = {"id": pyapps.ID, "seed": 42, "limit": 8}
KEYWORDS = {"name": "keywords", "label": 'Keys <tag> & "words"', "adapter": "cbom_bench.baseline"}
PROBE = {"name": "probe", "label": "Alternating answers", "adapter": "probes.scanner"}

SCANNER = '''
NAME, CLAIMS = "probe", "Always lists MD5, claims use on odd repeats"

def identity(**options):
    return {"name": NAME, "version": "1"}

def adapter(output, cache, repeat, entry, mode="alternate"):
    def scan(directory):
        assert entry in ("app.py", "main.py")
        assert list(directory.parent.iterdir()) == [directory]
        if mode == "exit":
            raise SystemExit(0)
        if mode == "fail" or (mode == "once" and not (cache / "started").exists()):
            (cache / "started").touch()
            raise ValueError("scanner crashed")
        return {
            path.relative_to(directory).as_posix(): {"present": ["md5"], "uses": ["md5"] if repeat % 2 else []}
            for path in directory.rglob("*.py")
        }
    return scan
'''


def command(step, root, *args):
    return [sys.executable, "-m", "cbom_bench", "campaign", step, str(root), *args]


def plan(*scanners, repeats=1):
    return {"repeats": repeats, "suites": [dict(SUITE)], "scanners": list(scanners)}


class Campaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        base = Path(tmp.name)
        package = base / "probes"
        package.mkdir()
        (package / "__init__.py").touch()
        (package / "scanner.py").write_text(SCANNER)
        sys.path.insert(0, str(base))
        cls.addClassCleanup(sys.path.remove, str(base))
        cls.addClassCleanup(sys.modules.pop, PROBE["adapter"], None)
        cls.addClassCleanup(sys.modules.pop, "probes", None)
        path = os.pathsep.join([str(base), os.environ.get("PYTHONPATH", "")])
        cls.enterClassContext(patch.dict(os.environ, PYTHONPATH=path))

        cls.frozen = base / "frozen"
        file = base / "plan.json"
        file.write_text(json.dumps(plan(KEYWORDS)))
        subprocess.run(command("init", cls.frozen, "--plan", str(file)), capture_output=True, check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = shutil.copytree(self.frozen, Path(tmp.name) / "campaign")
        self.suite = self.root / "suites" / pyapps.ID

    def cli(self, step, *args, check=True):
        return subprocess.run(command(step, self.root, *args), capture_output=True, text=True, check=check)

    def run_cells(self, **kwargs):
        return campaign.run(self.root, stream=lambda line: None, **kwargs)

    def test_freeze_and_extend(self):
        original = campaign.read(self.root)
        suite, = original["suites"]
        cases = verified_manifest(self.suite)["cases"]
        self.assertEqual(sorted(case["index"] for case in cases.values()), list(range(8)))
        self.assertEqual(suite["cases"], 8)
        digest = hashlib.sha256((self.suite / "manifest.json").read_bytes()).hexdigest()
        self.assertEqual(suite["manifest"], digest)
        self.assertEqual(suite["sources"], inventory(digests(source_files(self.suite / "sources")))["sha256"])
        with patch.object(campaign, "generate", side_effect=AssertionError("regenerated")):
            self.assertEqual(campaign.init(self.root, plan(KEYWORDS)), original)
            extended = campaign.init(self.root, plan(KEYWORDS, PROBE, repeats=2))
        self.assertEqual(extended["suites"], [suite])
        self.assertEqual(campaign.read(self.root), extended)
        self.assertEqual(len(list(campaign.cells(extended))), 4)

    def test_refuse_rewriting_history(self):
        original = campaign.init(self.root, plan(KEYWORDS, PROBE, repeats=2))
        for change, message in (
            ({"suites": [{**SUITE, "seed": 7}]}, "frozen"),
            ({"suites": [{**SUITE, "limit": 4}]}, "frozen"),
            ({"scanners": [KEYWORDS]}, "dropped"),
            ({"scanners": [KEYWORDS, {**PROBE, "options": {"mode": "once"}}]}, "other settings"),
            ({"repeats": 1}, "only grow"),
            ({"suites": [dict(SUITE), dict(SUITE)]}, "suite ids must differ"),
        ):
            with self.subTest(change=change):
                with self.assertRaisesRegex(ValueError, message):
                    campaign.init(self.root, {**plan(KEYWORDS, PROBE, repeats=2), **change})
                self.assertEqual(campaign.read(self.root), original)

    def test_refuse_changed_inputs_even_when_done(self):
        self.run_cells()
        for file, message in ((next(self.suite.rglob("app.py")), "sources"), (self.suite / "manifest.json", "manifest")):
            with self.subTest(file=file):
                data = file.read_bytes()
                file.write_bytes(data + b"\n")
                with self.assertRaisesRegex(ValueError, message + " changed"):
                    self.run_cells()
                file.write_bytes(data)

    def test_breadth_first_and_suite_restriction(self):
        limited = {**PROBE, "suites": [jsapps.ID]}
        grid = plan(KEYWORDS, limited, repeats=2)
        grid["suites"].append({"id": jsapps.ID, "seed": 3})
        self.assertEqual(list(campaign.cells(grid)), [
            (pyapps.ID, "keywords", 1), (jsapps.ID, "keywords", 1), (jsapps.ID, "probe", 1),
            (pyapps.ID, "keywords", 2), (jsapps.ID, "keywords", 2), (jsapps.ID, "probe", 2),
        ])
        campaign.init(self.root, plan(KEYWORDS, limited))
        self.assertEqual(set(campaign.summarize(self.root)["cells"]), {f"{pyapps.ID}/keywords"})

    def test_resume_only_missing_or_truncated_cell(self):
        grid = campaign.init(self.root, plan(KEYWORDS, PROBE, repeats=2))
        done, failed = self.run_cells()
        self.assertFalse(failed)
        self.assertCountEqual(done, campaign.cells(grid))
        self.assertEqual(self.run_cells(), ([], []))
        key = (pyapps.ID, "probe", 2)
        cell = campaign.place(self.root, *key)
        shutil.rmtree(cell)
        self.assertEqual(self.run_cells(), ([key], []))
        (cell / "attempt.json").write_text('{"outcome":')
        self.assertEqual(self.run_cells(), ([key], []))
        self.assertEqual(campaign.status(self.root)["scanners"]["probe"][pyapps.ID],
                         {"completed": 2, "failed": 0, "pending": 0})
        self.assertEqual(campaign.summarize(self.root)["cells"][f"{pyapps.ID}/probe"]["completed"], 2)

    def test_only_intact_results_count(self):
        self.run_cells()
        cell = campaign.place(self.root, pyapps.ID, "keywords", 1)
        for name, replacement in (("score.json", ""), ("claims.json", "{}"), ("attempt.json", "null"),
                                  ("score.json", None), ("claims.json", None)):
            with self.subTest(name=name, replacement=replacement):
                file = cell / name
                data = file.read_bytes()
                if replacement is None:
                    file.unlink()
                else:
                    file.write_text(replacement)
                try:
                    self.assertEqual(campaign.outcome(cell), "pending")
                    self.assertEqual(campaign.summarize(self.root)["cells"][f"{pyapps.ID}/keywords"]["completed"], 0)
                finally:
                    file.write_bytes(data)

    def test_retry_keeps_failed_attempt(self):
        campaign.init(self.root, plan(KEYWORDS, {**PROBE, "options": {"mode": "once"}}))
        key = (pyapps.ID, "probe", 1)
        self.assertEqual(self.run_cells(only=["probe"]), ([key], []))
        cell = campaign.place(self.root, *key)
        failed, = (cell.parent / "failed").iterdir()
        self.assertEqual(campaign.outcome(failed), "failed")
        self.assertIn("scanner crashed", read_json(failed / "attempt.json")["error"])
        self.assertFalse((failed / "claims.json").exists())
        self.assertFalse((failed / "score.json").exists())
        self.assertEqual(campaign.outcome(cell), "completed")

    def test_failure_stops_only_that_scanner(self):
        campaign.init(self.root, plan({**PROBE, "options": {"mode": "fail"}}, KEYWORDS, repeats=2))
        result = self.cli("run", "--retries", "0", "--jobs", "1", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("scanner crashed", result.stdout)
        self.assertIn("1 cells failed", result.stderr)
        status = json.loads(self.cli("status").stdout)["scanners"]
        self.assertEqual(status["probe"][pyapps.ID], {"completed": 0, "failed": 1, "pending": 1})
        self.assertEqual(status["keywords"][pyapps.ID], {"completed": 2, "failed": 0, "pending": 0})

    def test_clean_exit_without_a_score_is_a_failure(self):
        campaign.init(self.root, plan(KEYWORDS, {**PROBE, "options": {"mode": "exit"}}))
        done, failed = self.run_cells(only=["probe"], retries=0)
        self.assertEqual(done, [])
        self.assertEqual([cell for cell, error in failed], [(pyapps.ID, "probe", 1)])

    def test_summary_counts_per_project_and_role(self):
        campaign.init(self.root, plan(KEYWORDS, PROBE, repeats=2))
        self.run_cells()
        summary = campaign.summarize(self.root)
        self.assertEqual(summary["suites"][pyapps.ID]["pairs"], 4)
        cell = summary["cells"][f"{pyapps.ID}/probe"]
        self.assertEqual(cell["moved"], {"present": 0, "uses": 8})
        self.assertEqual([row["repeat"] for row in cell["runs"]], [1, 2])
        first, second = [row["roles"]["uses"] for row in cell["runs"]]
        self.assertEqual((first["tp"], first["fp"], first["fn"]), (4, 4, 8))
        self.assertEqual((first["precision"], first["recall"]), (0.5, 1 / 3))
        self.assertAlmostEqual(first["f1"], 0.4)
        self.assertEqual((first["exact_files"], first["pairs_correct"], first["pairs_total"]), (2, 1, 4))
        self.assertEqual(first["traits"]["direct"], {"positives": 6, "found": 4, "negatives": 0, "claimed": 0})
        self.assertEqual((second["precision"], second["recall"], second["f1"]), (None, 0, None))
        self.assertEqual((second["exact_files"], second["pairs_correct"]), (0, 0))
        self.assertEqual(summary["cells"][f"{pyapps.ID}/keywords"]["moved"], {"present": 0})

    def test_run_one_suite_only(self):
        key = (pyapps.ID, "keywords", 1)
        self.assertEqual(self.run_cells(suites_only=("another-suite",)), ([], []))
        self.assertEqual(self.cli("run", "--only-suite", "another-suite").stdout.splitlines()[0], "0 cells to do")
        self.assertEqual(campaign.status(self.root)["scanners"]["keywords"][pyapps.ID]["pending"], 1)
        self.assertEqual(self.run_cells(suites_only=(pyapps.ID,)), ([key], []))

    def repositories(self, seed, *scanners, limit=4):
        root = self.root.with_name(f"repo-{seed}")
        suite = {"id": pyrepo.ID, "seed": seed, "limit": limit}
        campaign.init(root, {**plan(*scanners), "suites": [suite]})
        for scanner in scanners:
            self.assertEqual(campaign.run_cell(root, pyrepo.ID, scanner["name"], 1), "completed")
        return root

    def test_group_scores_and_invocations(self):
        root = self.repositories(42, KEYWORDS, limit=82)
        cell = campaign.place(root, pyrepo.ID, "keywords", 1)
        attempt = read_json(cell / "attempt.json")
        for project in attempt["projects"].values():
            project["seconds"] = 0.002
        large = [row for row in attempt["projects"].values() if row["files"] == 100]
        for index, row in enumerate(large, 1):
            row.update(seconds=index, reported={"cost_usd": index / 10, "input_tokens": 20 * index,
                                                "output_tokens": 4, "seconds_median": 0.5, "seconds_p95": 1})
        campaign.write(cell / "attempt.json", attempt)
        summary = campaign.summarize(root)
        suite = summary["suites"][pyrepo.ID]
        self.assertEqual(suite["pairs"], 41)
        self.assertEqual(suite["groups"], ["10 files", "100 files"])
        run, = summary["cells"][f"{pyrepo.ID}/keywords"]["runs"]
        groups = run["roles"]["present"]["groups"]
        self.assertEqual(groups, read_json(cell / "score.json")["roles"]["present"]["groups"])
        self.assertGreater(groups["10 files"]["traits"]["depth-1"]["positives"], 0)
        self.assertEqual(run["effort"]["10 files"]["projects"], 80)
        self.assertNotIn("cost_usd", run["effort"]["10 files"])
        hundred = run["effort"]["100 files"]
        self.assertEqual((hundred["projects"], hundred["seconds"], hundred["seconds_median"]), (2, 3, 1.5))
        self.assertAlmostEqual(hundred["cost_usd"], 0.15)
        self.assertEqual((hundred["input_tokens"], hundred["output_tokens"]), (30, 4))
        html = league.page(summary)
        for phrase in ("Precision", "Recall", "False claims per repository", "Repositories entirely right",
                       "Median time · log scale", "2 ms", "1.5 s", "$0.15", "Recall by dependency depth",
                       "Depth 5", "73 positives", "82 repositories in 41 twin pairs", escape(KEYWORDS["label"])):
            self.assertIn(phrase, html)
        for absent in ("1000 files", "Median request", "95th percentile request", "<details", KEYWORDS["label"]):
            self.assertNotIn(absent, html)
        del large[0]["reported"]["cost_usd"]
        campaign.write(cell / "attempt.json", attempt)
        self.assertNotIn("Mean cost", league.page(campaign.summarize(root)))

    def test_combine_repository_seeds_of_different_component_counts(self):
        first, second = [campaign.summarize(self.repositories(seed, PROBE, KEYWORDS)) for seed in (42, 43)]
        both = campaign.combine([first, second])
        suite = both["suites"][pyrepo.ID]
        self.assertEqual(suite["seeds"], [42, 43])
        self.assertEqual(suite["cases_by_seed"], {"42": 22, "43": 20})
        cell = both["cells"][f"{pyrepo.ID}/probe"]
        self.assertEqual([run["seed"] for run in cell["runs"]], [42, 43])
        exact = [run["roles"]["uses"]["groups"]["10 files"]["exact"] for run in cell["runs"]]
        self.assertEqual(league.exact(cell, "uses", 22)[0], (exact[0] / 22 + exact[1] / 20) / 2)
        html = league.page(both)
        self.assertIn("42 components", html)
        self.assertEqual(html.count(">Precision<"), 2)
        self.assertIn("2 seeds: 42, 43", html)
        self.assertIn('class="range"', html)
        self.assertIn('Alternating answers <small>by execution</small>', html)
        self.assertIn(escape(KEYWORDS["label"]) + ' <small>by presence</small>', html)
        second["suites"][pyrepo.ID]["projects"]["10 files"] += 2
        with self.assertRaisesRegex(ValueError, "another size"):
            campaign.combine([first, second])

    def test_application_page_and_request_times(self):
        role = {"exact_files": 4, "pairs_correct": 1, "pairs_total": 4}
        run = {"seed": 42, "seconds": 4, "scanner": {}, "roles": {"present": role}}
        cell = {"suite": pyapps.ID, "scanner": "keys", "label": "Keys", "planned": 1, "completed": 1,
                "runs": [run], "moved": {}}
        suite = {"title": "Apps", "cases": 8, "pairs": 4, "seed": 42, "traits": {}}
        summary = {"suites": {pyapps.ID: suite}, "cells": {f"{pyapps.ID}/keys": cell}, "scanners": ["keys"]}
        # The full offline page before grouped suites were introduced.
        self.assertEqual(hashlib.sha256(league.page(summary).encode()).hexdigest(),
                         "9770d49f68770e962f6bda258b768149f9a4228f35b277ffc6cc46d232dbc727")
        campaign.run_cell(self.root, pyapps.ID, "keywords", 1)
        path = campaign.place(self.root, pyapps.ID, "keywords", 1) / "attempt.json"
        attempt = read_json(path)
        attempt["scanner"]["reported"] = {"seconds_median": 0.24, "seconds_p95": 1.25, "cost_usd": 0}
        campaign.write(path, attempt)
        html = league.page(campaign.summarize(self.root))
        for phrase in ("Median request", "95th percentile request", "240 ms", "1.25 s", "$0.00", "token counts"):
            self.assertIn(phrase, html)

    def test_filtered_run_and_report(self):
        campaign.init(self.root, plan(KEYWORDS, PROBE, repeats=2))
        self.cli("run", "--scanner", "keywords", "--upto", "1")
        status = json.loads(self.cli("status").stdout)
        self.assertEqual(status["suites"], {pyapps.ID: 8})
        self.assertEqual(status["scanners"]["keywords"][pyapps.ID], {"completed": 1, "failed": 0, "pending": 1})
        self.assertEqual(status["scanners"]["probe"][pyapps.ID]["pending"], 2)
        self.cli("run", "--scanner", "probe")
        self.cli("summary")
        summary = read_json(self.root / "summary.json")
        html = league.page(summary)
        self.assertTrue(html.startswith("<!doctype html>") and html.endswith("</html>"))
        self.assertIn(pyapps.TITLE, html)
        self.assertIn(PROBE["label"], html)
        self.assertNotIn(KEYWORDS["label"], html)
        self.assertIn(escape(KEYWORDS["label"]), html)
        self.assertIn("1 of 2 runs", html)
        self.assertIn("What one run takes", html)
        machine, = summary["machines"]
        self.assertEqual(machine["runs"], 3)
        self.assertGreaterEqual(machine["cpus"], 1)
        self.assertNotIn("load", machine)
        self.assertIn("3 runs on ", html)
        for cell in summary["cells"].values():
            for scored in cell["runs"]:
                self.assertGreaterEqual(scored["seconds"], 0)
        # Each thing is said once: who makes no claim, and who answers the most applications exactly.
        self.assertEqual(html.count("makes no claim about this"), 1)
        self.assertIn('<p class="verdict">Alternating answers answers the most applications exactly: ', html)
        self.assertNotIn("<details", html)
        self.assertNotIn(str(self.root.parent), html)
        self.assertNotIn(str(Path.cwd()), html)
        self.cli("report")
        self.assertEqual((self.root / "comparison.html").read_text(), html)

    def test_explorer_groups_projects_by_trait(self):
        campaign.init(self.root, plan(KEYWORDS))
        self.run_cells()
        suite = self.root / "suites" / pyapps.ID
        claims = read_json(campaign.place(self.root, pyapps.ID, "keywords", 1) / "claims.json")
        out = self.root / "explorer.html"
        report(suite, claims, out, "Keywords")
        data = json.loads(out.read_text().split("const data=", 1)[1].split(";\n", 1)[0])
        self.assertEqual(data["unit"], "project")
        held = {trait for case in data["cases"] for trait in case["form"].split("+")}
        self.assertGreater(len(held), 2)
        self.assertEqual(data["traits"], {trait: apps.TRAIT_TITLES[trait] for trait in apps.TRAITS if trait in held})
        self.assertEqual(list(data["traits"]), [trait for trait in apps.TRAITS if trait in held])
        # A project's source names each of its files on a line of its own.
        for case in data["cases"]:
            self.assertTrue(case["source"].startswith("======== "))
            self.assertIn("======== app.py\n", case["source"])


    def test_report_over_several_seeds(self):
        campaign.init(self.root, plan(KEYWORDS, PROBE, repeats=2))
        self.run_cells()
        other = self.root.with_name("other")
        fresh = plan(KEYWORDS, PROBE)
        fresh["suites"][0]["seed"] = 43
        campaign.init(other, fresh)
        campaign.run(other, stream=lambda line: None, only=("keywords",))
        first, second = campaign.summarize(self.root), campaign.summarize(other)
        both = campaign.combine([first, second])
        self.assertEqual(both["suites"][pyapps.ID]["seeds"], [42, 43])
        self.assertEqual(first["suites"][pyapps.ID]["seeds"], [42])
        keywords, probe = (both["cells"][f"{pyapps.ID}/{name}"] for name in ("keywords", "probe"))
        self.assertEqual([(run["seed"], run["repeat"]) for run in keywords["runs"]], [(42, 1), (42, 2), (43, 1)])
        self.assertEqual((keywords["completed"], keywords["planned"]), (3, 3))
        self.assertEqual((probe["completed"], probe["planned"]), (2, 3))
        # Two repeats of one seed weigh as much as one run of another seed.
        runs = [{"seed": 42, "x": 0.2}, {"seed": 42, "x": 0.4}, {"seed": 43, "x": 0.9}, {"seed": 44, "x": None}]
        value, low, high = league.spread(runs, lambda run: run["x"])
        self.assertEqual((round(value, 6), low, high), (0.6, 0.2, 0.9))
        # The lowest and highest run are printed when they differ, and left out when they agree.
        self.assertEqual(league.ranged(0.616, 0.62), "<small>61.6–62.0</small>")
        self.assertEqual(league.ranged(0.7033, 0.7042), "")
        self.assertEqual(league.ranged(None, None), "")
        # The alternating scanner changed answers within seed 42. Nothing is compared across seeds.
        self.assertEqual(probe["moved"], first["cells"][f"{pyapps.ID}/probe"]["moved"])
        self.assertEqual(keywords["moved"], {"present": 0})
        html = league.page(both)
        self.assertIn("2 seeds: 42, 43", html)
        self.assertIn("1 of 2 seeds", html)
        self.assertIn("16 applications · 2 seeds, each a new draw of every suite", html)
        self.assertIn("a new draw of every suite", html)
        self.assertNotIn("a new draw of every suite", league.page(first))
        self.cli("report", "--also", str(other))
        self.assertEqual((self.root / "comparison.html").read_text(), html)
        for wrong, message in (([first, first], "seed 42 in two campaigns"),):
            with self.assertRaisesRegex(ValueError, message):
                campaign.combine(wrong)
        smaller = json.loads(json.dumps(second))
        smaller["suites"][pyapps.ID]["cases"] = 4
        with self.assertRaisesRegex(ValueError, "another size"):
            campaign.combine([first, smaller])


class Sample(unittest.TestCase):
    def test_every_project_suite_can_be_cut_to_whole_pairs_and_stays_verified(self):
        from cbom_bench import apps
        from tests.test_javaapps import has_jdk

        for suite_id in ("python-apps-v1", "javascript-apps-v1", "java-apps-v1", "python-apps-hard-v1"):
            if suite_id == "java-apps-v1" and not has_jdk():
                continue
            with self.subTest(suite=suite_id), tempfile.TemporaryDirectory() as tmp:
                frozen = campaign.freeze(tmp, {"id": suite_id, "seed": 43, "limit": 4})
                root = Path(tmp) / "suites" / suite_id
                cases = verified_manifest(root)["cases"]
                self.assertEqual((frozen["cases"], sorted(case["index"] for case in cases.values())), (4, [0, 1, 2, 3]))
                self.assertEqual(len(apps.pairs(cases)), 2)
                # Sources that go missing without the manifest saying so are still refused.
                last = next(name for name, case in cases.items() if case["index"] == 3)
                shutil.rmtree(root / "sources" / last)
                with self.assertRaises(ValueError):
                    verified_manifest(root)
                first = next(name for name, case in cases.items() if case["index"] == 2)
                shutil.rmtree(root / "sources" / first)
                with self.assertRaises(ValueError):
                    verified_manifest(root)


class CellLock(unittest.TestCase):
    def test_a_cell_has_one_owner(self):
        import os
        import tempfile
        from pathlib import Path

        from cbom_bench import campaign

        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / ".repeat-01.lock"
            self.assertTrue(campaign.claim(lock))
            # The owner is alive, so nobody else gets the cell.
            self.assertFalse(campaign.claim(lock))
            # An owner that is gone, or a lock that never got its owner written, is taken over.
            lock.write_text("999999999")
            self.assertTrue(campaign.claim(lock))
            self.assertEqual(lock.read_text(), str(os.getpid()))
            lock.write_text("")
            self.assertTrue(campaign.claim(lock))
