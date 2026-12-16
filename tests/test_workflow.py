import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cbom_bench import ROLES
from cbom_bench.adapters import read_json, scan
from cbom_bench.baseline import keywords
from cbom_bench.compare import compare
from cbom_bench.generate import generate
from cbom_bench.inputs import inventory
from cbom_bench.report import report
from cbom_bench.workflow import run
from scanners import hoba, hoba_screen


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
            hoba.rows(result), {"a.py": {"uses": ["sha384"]}, "b.py": {"uses": []}}
        )
        for change in (
            {"chunks_failed": 1},
            {"files_skipped": {"error": 1}},
            {"files_scanned": 1},
        ):
            with self.assertRaises(ValueError):
                hoba.rows({**result, "stats": {**result["stats"], **change}})
        # The record carries what the classifier was asked, and only what the tool wrote.
        usage = {"requests": 3, "input_tokens": 4100, "cached_tokens": 0, "retries": 1, "wall_s": 12.34}
        for stats, expected in (
            (usage, {"requests": 3, "input_tokens": 4100, "cached_tokens": 0, "retries": 1, "seconds": 12.3}),
            ({}, {}),
        ):
            (self.work / "findings.json").write_text(
                json.dumps({**result, "tool_version": "1", "stats": {**result["stats"], **stats}})
            )
            self.assertEqual(
                hoba.reported(self.work), {"tool_version": "1", "criteria": None, "config": None, **expected}
            )
        result["occurrences"][0]["detail"] = {}
        with self.assertRaisesRegex(ValueError, "unresolved"):
            hoba.rows(result)

    def test_screen_contract(self):
        result = {
            "tool": "hoba-sec",
            "files": 2,
            "signs": [
                {"tag": "sha2", "file": "a.py", "variants": ["SHA-512", "SHA-224"]},
                {"tag": "md5", "file": "b.py", "variants": []},
            ],
        }
        names = ["a.py", "b.py"]
        self.assertEqual(
            hoba_screen.rows(result, names),
            {"a.py": {"uses": ["sha512"]}, "b.py": {"uses": []}},
        )
        for change in ({"files": 1}, {"tool": "other"}):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                hoba_screen.rows({**result, **change}, names)
        result["signs"][0]["variants"] = []
        with self.assertRaisesRegex(ValueError, "unresolved"):
            hoba_screen.rows(result, names)
        result["signs"][0]["file"] = "c.py"
        with self.assertRaisesRegex(ValueError, "unexpected"):
            hoba_screen.rows(result, names)

    def test_run_records_the_attempt(self):
        output = self.work / "run"
        cmd = [sys.executable, "-m", "cbom_bench", "run", str(self.root)]
        cmd += ["--adapter", "cbom_bench.baseline", "-o", str(output)]
        subprocess.run(cmd, check=True, capture_output=True)
        self.assertEqual(read_json(output / "claims.json"), self.claims)
        self.assertEqual(read_json(output / "score.json")["fp"], 12)
        record = read_json(output / "attempt.json")
        self.assertEqual(record["schema"], "cbom-bench/attempt/v1")
        self.assertEqual(record["outcome"], "completed")
        self.assertEqual(record["suite"], "python-hash-v1")
        self.assertEqual(record["scanner"]["name"], "keywords")
        self.assertEqual(record["inputs"]["files"], 24)
        self.assertEqual(
            record["artifacts"]["claims.json"],
            hashlib.sha256((output / "claims.json").read_bytes()).hexdigest(),
        )
        # The record travels with raw output. It names no seed, case or answer.
        text = (output / "attempt.json").read_text()
        for private in ('"seed"', '"form"', '"group"', '"uses"'):
            self.assertNotIn(private, text)
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def test_scan_failure_keeps_a_record_and_no_score(self):
        output = self.work / "failed"
        with (
            patch(
                "scanners.hoba.subprocess.run",
                side_effect=subprocess.CalledProcessError(1, "hoba"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            run(self.root, "scanners.hoba", {"executable": "hoba"}, output)
        self.assertFalse((output / "claims.json").exists())
        self.assertFalse((output / "score.json").exists())
        record = read_json(output / "attempt.json")
        self.assertEqual(record["outcome"], "failed")
        self.assertIn("CalledProcessError", record["error"])

    def test_run_rejects_a_missing_role_and_a_non_adapter(self):
        roles = self.work / "roles-suite"
        generate(roles, 1, ROLES)
        with self.assertRaisesRegex(ValueError, "needs mentions"):
            run(roles, "cbom_bench.baseline", {}, self.work / "no")
        with self.assertRaisesRegex(ValueError, "not a scanner adapter"):
            run(self.root, "cbom_bench.score", {}, self.work / "no")
        self.assertFalse((self.work / "no").exists())

    def test_repeats_report_changed_decisions(self):
        module = self.work / "flaky_adapter.py"
        module.write_text(
            "from cbom_bench.baseline import keywords\n"
            "NAME, CLAIMS, calls = 'flaky', 'test', []\n"
            "def identity(): return {'name': NAME, 'version': '1', 'settings': {}}\n"
            "def adapter(output):\n"
            "    def invoke(directory):\n"
            "        calls.append(1)\n"
            "        rows = {k: {'uses': v['uses']} for k, v in keywords(directory).items()}\n"
            "        if len(calls) == 2:\n"
            "            rows = {k: {'uses': []} for k in rows}\n"
            "        if len(calls) == 3:\n"
            "            raise ValueError('scanner crashed')\n"
            "        return rows\n"
            "    return invoke\n"
        )
        sys.path.insert(0, str(self.work))
        self.addCleanup(sys.path.remove, str(self.work))
        output = self.work / "repeats"
        with self.assertRaisesRegex(ValueError, "repeat 3"), redirect_stdout(io.StringIO()):
            run(self.root, "flaky_adapter", {}, output, repeats=3)
        result = read_json(output / "stability.json")
        self.assertEqual((result["planned"], result["completed"]), (3, 2))
        self.assertEqual(len(result["failed"]), 1)
        # 12 false alarms in the first repeat and 12 misses in the second.
        self.assertEqual(len(result["unstable"]), 24)
        self.assertEqual(
            read_json(output / "repeat-03" / "attempt.json")["outcome"], "failed"
        )
        self.assertEqual(read_json(output / "repeat-02" / "attempt.json")["repeat"], 2)

    def adapter_module(self, name, body):
        """A throwaway adapter module. body defines rows(directory, call)."""
        (self.work / f"{name}.py").write_text(
            "NAME, CLAIMS, calls = 'probe', 'test', []\n"
            "def identity(): return {'name': NAME, 'version': '1', 'settings': {}}\n"
            "def adapter(output):\n"
            "    def invoke(directory):\n"
            "        calls.append(1)\n"
            "        return rows(directory, len(calls))\n"
            "    return invoke\n" + body
        )
        if str(self.work) not in sys.path:
            sys.path.insert(0, str(self.work))
            self.addCleanup(sys.path.remove, str(self.work))
        return name

    def test_run_summarises_every_supported_role_set(self):
        names = "{p.relative_to(directory).as_posix() for p in directory.rglob('*.py')}"
        both = self.adapter_module(
            "both_roles",
            "ROLES = ('uses', 'mentions')\n"
            f"def rows(directory, call): return {{n: {{'uses': [], 'mentions': []}} for n in {names}}}\n",
        )
        mentions = self.adapter_module(
            "mentions_only",
            f"def rows(directory, call): return {{n: {{'mentions': []}} for n in {names}}}\n",
        )
        roles = self.work / "roles-suite"
        generate(roles, 1, ROLES)
        semantics = self.work / "semantics-suite"
        generate(semantics, 1, "python-hash-semantics-v1")
        for root, module, text in (
            (roles, both, "Exact files 0/9"),
            (semantics, mentions, "Usage not claimed   30 files, scored for mentions"),
        ):
            shown = io.StringIO()
            with redirect_stdout(shown):
                run(root, module, {}, self.work / f"out-{module}")
            self.assertIn(text, shown.getvalue())
            record = read_json(self.work / f"out-{module}" / "attempt.json")
            self.assertEqual(record["outcome"], "completed")
        with redirect_stdout(io.StringIO()):
            run(roles, both, {}, self.work / "out-both-repeats", repeats=2)
        result = read_json(self.work / "out-both-repeats" / "stability.json")
        self.assertEqual((result["completed"], result["unstable"]), (2, []))

    def test_repeats_that_score_different_roles_are_not_compared(self):
        names = "{p.name for p in directory.rglob('*.py')}"
        module = self.adapter_module(
            "changing_roles",
            "def rows(directory, call):\n"
            "    roles = ('uses',) if call == 1 else ('uses', 'mentions')\n"
            f"    return {{n: {{role: [] for role in roles}} for n in {names}}}\n",
        )
        root = self.work / "semantics-suite"
        generate(root, 1, "python-hash-semantics-v1")
        output = self.work / "changing"
        with self.assertRaisesRegex(ValueError, "different roles"), redirect_stdout(io.StringIO()):
            run(root, module, {}, output, repeats=2)
        result = read_json(output / "stability.json")
        self.assertEqual((result["comparable"], result["errors"], result["unstable"]), (False, [], []))

    def test_failed_attempts_keep_a_record_and_no_result(self):
        with self.assertRaisesRegex(ValueError, "empty run label"):
            run(self.root, "cbom_bench.baseline", {}, self.work / "blank", label=" ")
        self.assertFalse((self.work / "blank").exists())
        # A failure while writing the report must not leave a score behind.
        output = self.work / "late"
        with (
            patch("cbom_bench.workflow.report", side_effect=ValueError("no report")),
            self.assertRaisesRegex(ValueError, "no report"),
        ):
            run(self.root, "cbom_bench.baseline", {}, output)
        self.assertEqual(read_json(output / "attempt.json")["outcome"], "failed")
        for name in ("claims.json", "score.json", "report.html"):
            self.assertFalse((output / name).exists())
        # An adapter that exits the interpreter still leaves a record.
        module = self.adapter_module(
            "exits", "def rows(directory, call): raise SystemExit(1)\n"
        )
        with self.assertRaises(SystemExit):
            run(self.root, module, {}, self.work / "exit")
        record = read_json(self.work / "exit" / "attempt.json")
        self.assertEqual((record["outcome"], record["error"]), ("failed", "SystemExit: 1"))

    def test_attempt_records_the_machine_without_naming_it(self):
        from cbom_bench import attempt

        with redirect_stdout(io.StringIO()):
            run(self.root, "cbom_bench.baseline", {}, self.work / "machine")
        record = read_json(self.work / "machine" / "attempt.json")
        machine = record["environment"]
        # Exactly these facts: no host name, user or path identifies the machine's owner.
        self.assertEqual(
            sorted(machine), ["cpu", "cpus", "gpu_load", "gpus", "load", "machine", "memory_gb", "platform", "python"]
        )
        self.assertGreaterEqual(machine["cpus"], 1)
        self.assertIsInstance(machine["gpus"], list)
        listing = "NVIDIA Example 1, 37\nNVIDIA Example 2, 96\n"
        with patch.object(attempt, "answer", side_effect=lambda command: listing if command[0] == "nvidia-smi" else ""):
            seen = attempt.hardware()
        self.assertEqual((seen["gpus"], seen["gpu_load"]), (["NVIDIA Example 1", "NVIDIA Example 2"], 96))
        # A machine that answers nothing still yields a record, with the gaps left null.
        with patch.object(attempt, "answer", return_value=""), \
                patch.object(attempt.os, "getloadavg", side_effect=OSError), \
                patch.object(attempt.os, "sysconf", side_effect=ValueError), \
                patch.object(attempt.Path, "is_file", return_value=False), \
                patch.object(attempt.platform, "processor", return_value=""):
            self.assertEqual(
                attempt.hardware(),
                {"cpu": None, "cpus": attempt.os.cpu_count(), "memory_gb": None, "gpus": [], "gpu_load": None, "load": None},
            )

    def test_attempt_records_scanned_bytes_and_no_option_values(self):
        output = self.work / "options"
        with self.assertRaises(TypeError):
            run(self.root, "cbom_bench.baseline", {"token": "example-only"}, output)
        text = (output / "attempt.json").read_text()
        self.assertNotIn("example-only", text)
        self.assertEqual(read_json(output / "attempt.json")["adapter"]["options"], ["token"])
        # A nested file that happens to share the record's name is still listed.
        module = self.adapter_module(
            "nested",
            "from cbom_bench.baseline import keywords\n"
            "def adapter(output):\n"
            "    def invoke(directory):\n"
            "        (output / 'attempt.json').write_text('{}')\n"
            "        return {k: {'uses': v['uses']} for k, v in keywords(directory).items()}\n"
            "    return invoke\n"
            "def rows(directory, call): return {}\n",
        )
        with redirect_stdout(io.StringIO()):
            run(self.root, module, {}, self.work / "nested-out")
        record = read_json(self.work / "nested-out" / "attempt.json")
        self.assertIn("raw/attempt.json", record["artifacts"])
        scanned = {path: case["sha256"] for path, case in self.cases.items()}
        self.assertEqual(record["inputs"], inventory(scanned))

    def test_report_keeps_a_sealed_seed_exact(self):
        root = self.work / "sealed"
        seed = 2**127 + 12345
        generate(root, seed)
        output = self.work / "sealed.html"
        report(root, keywords(root / "sources"), output, "Keywords")
        payload = json.loads(output.read_text().split("const data=", 1)[1].split(";\n", 1)[0])
        self.assertEqual(payload["seed"], str(seed))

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
