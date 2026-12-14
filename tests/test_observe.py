import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cbom_bench import ROLES, USAGE, observe as module
from cbom_bench.evidence import evidence
from cbom_bench.generate import generate
from cbom_bench.inputs import source_files
from cbom_bench.observe import WORKLOAD, observe, run_file

SEMANTICS = "python-hash-semantics-v1"
SHA2 = ("sha256", "sha384", "sha512")
RUNNER = "cbom_bench.observe.run_file"


class Suites(unittest.TestCase):
    def test_runtime_agrees_with_static_truth(self):
        expected = {USAGE: (12, 60), ROLES: (9, 18), SEMANTICS: (21, 69)}
        with tempfile.TemporaryDirectory() as tmp:
            for suite, (positive, negative) in expected.items():
                with self.subTest(suite):
                    root = Path(tmp) / suite
                    cases = generate(root, 17, suite)["cases"]
                    before = source_files(root)
                    observed = observe(root)
                    self.assertEqual(
                        observed, {path: case["uses"] for path, case in cases.items()}
                    )
                    plain = evidence(root)
                    report = evidence(root, execute=True)
                    self.assertEqual(source_files(root), before)
                    self.assertNotIn("workload", plain)
                    self.assertEqual(report["workload"], WORKLOAD)
                    self.assertEqual(
                        report["coverage"]["executed"],
                        {"positive": positive, "negative": negative, "unknown": 0},
                    )
                    # Running changes the executed role and nothing else.
                    static = {role for role in report["coverage"] if role != "executed"}
                    for role in static:
                        self.assertEqual(report["coverage"][role], plain["coverage"][role])
                    self.assertEqual(
                        [row for row in report["records"] if row["role"] in static],
                        [row for row in plain["records"] if row["role"] in static],
                    )
                    rows = [row for row in report["records"] if row["role"] == "executed"]
                    self.assertEqual(len(rows), len(cases) * 3)
                    for row in rows:
                        self.assertEqual(row["verifier"], RUNNER)
                        self.assertEqual(row["sha256"], cases[row["path"]]["sha256"])
                        ran = row["algorithm"] in observed[row["path"]]
                        self.assertEqual(row["status"], "positive" if ran else "negative")


class RunFile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sources = Path(tmp.name) / "sources"
        self.sources.mkdir()

    def write(self, name, text):
        path = self.sources / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def run_source(self, text, vocabulary=SHA2, **options):
        return run_file(self.write("program.py", text), vocabulary, **options)

    def test_direct_call(self):
        self.assertEqual(
            self.run_source('import hashlib\nresult = hashlib.sha256(b"abc").hexdigest()\n'),
            ["sha256"],
        )

    def test_aliased_import(self):
        self.assertEqual(
            self.run_source('from hashlib import sha256 as f\nresult = f(b"abc").hexdigest()\n'),
            ["sha256"],
        )

    def test_several_calls_are_sorted_and_unique(self):
        source = (
            "import hashlib\nfrom hashlib import sha256 as f\n"
            'hashlib.sha512(b"abc")\nf(b"abc")\nhashlib.sha256(b"abc")\n'
        )
        self.assertEqual(self.run_source(source), ["sha256", "sha512"])

    def test_constructor_by_name(self):
        source = 'import hashlib\nresult = hashlib.new("SHA384", b"abc").hexdigest()\n'
        self.assertEqual(self.run_source(source), ["sha384"])
        self.assertEqual(
            self.run_source('import hashlib\nhashlib.new(name="sha3_256")\n'), []
        )

    def test_uncalled_function(self):
        source = "import hashlib\ndef compute(data):\n    return hashlib.sha256(data)\n"
        self.assertEqual(self.run_source(source), [])

    def test_dead_branch(self):
        source = 'import hashlib\nif False:\n    hashlib.sha256(b"abc")\n'
        self.assertEqual(self.run_source(source), [])

    def test_only_the_vocabulary_is_observed(self):
        source = 'import hashlib\nhashlib.md5(b"abc")\nhashlib.sha256(b"abc")\n'
        self.assertEqual(self.run_source(source), ["sha256"])
        self.assertEqual(self.run_source(source, ("md5", "sha1")), ["md5"])
        # An id without a hashlib constructor of that name is ignored.
        self.assertEqual(self.run_source(source, ("sha256", "sha3-256", "new")), ["sha256"])
        self.assertEqual(module.observable(("sm3", "sha512", "md5")), ["md5", "sha512"])

    def test_sibling_import_in_a_project_directory(self):
        app = self.write("project/app.py", 'from helper import digest\nresult = digest(b"abc")\n')
        helper = self.write(
            "project/helper.py",
            "import hashlib\ndef digest(data):\n    return hashlib.sha512(data).hexdigest()\n",
        )
        self.write("other/app.py", "result = None\n")
        before = source_files(self.sources)
        # The call sits in the sibling. It runs when the caller is the entry point.
        self.assertEqual(run_file(app, SHA2, sources=self.sources), ["sha512"])
        self.assertEqual(run_file(helper, SHA2, sources=self.sources), [])
        self.assertEqual(run_file(self.sources / "other/app.py", SHA2, sources=self.sources), [])
        # The tree defaults to the directory of the file.
        self.assertEqual(run_file(app, SHA2), ["sha512"])
        # No bytecode cache or other file appears beside the originals.
        self.assertEqual(source_files(self.sources), before)

    def test_standard_output_is_not_the_result(self):
        source = (
            'import hashlib, json, sys\nhashlib.sha256(b"abc")\n'
            'print(json.dumps({"invoked": ["sha512"], "foreign": []}))\n'
            'print(json.dumps({"missing": "cryptography"}), file=sys.stderr)\n'
        )
        self.assertEqual(self.run_source(source), ["sha256"])
        # The fixture sees its own path and nothing about the result channel.
        probe = 'import hashlib, sys\nif len(sys.argv) == 1:\n    hashlib.sha384(b"abc")\n'
        self.assertEqual(self.run_source(probe), ["sha384"])

    def test_missing_package_is_unknown(self):
        source = 'import hashlib\nhashlib.sha256(b"abc")\nimport cbom_bench_no_such_package\n'
        self.assertIsNone(self.run_source(source))
        self.assertIsNone(self.run_source("from cbom_bench_no_such_package.sub import name\n"))

    def test_uninstrumented_package_is_unknown(self):
        # A module outside the standard library and the source tree could reach
        # an algorithm unseen, so even a completed run establishes nothing.
        with tempfile.TemporaryDirectory() as outside:
            Path(outside, "vendored_library.py").write_text("value = 1\n")
            source = f"import sys\nsys.path.append({outside!r})\nimport vendored_library\n"
            self.assertIsNone(self.run_source(source))
            self.assertIsNone(
                self.run_source(source + 'import hashlib\nhashlib.sha256(b"abc")\n')
            )
            # A namespace package has no file of its own, in a project directory too.
            Path(outside, "vendored_namespace").mkdir()
            nested = self.write(
                "project/app.py",
                f"import sys\nsys.path.append({outside!r})\nimport vendored_namespace\n",
            )
            self.assertIsNone(run_file(nested, SHA2, sources=self.sources))

    def test_broken_import_is_a_failure(self):
        # Only a package from outside the tree and the standard library is unknown.
        with self.assertRaisesRegex(ValueError, r"execution failed program\.py: ImportError"):
            self.run_source("from hashlib import no_such_constructor\n")
        self.write("helper.py", "value = 1\n")
        with self.assertRaisesRegex(ValueError, r"execution failed program\.py: ImportError"):
            self.run_source("from helper import no_such_name\n")

    def test_failure_names_the_file(self):
        path = self.write("project/app.py", 'raise RuntimeError("boom")\n')
        with self.assertRaisesRegex(
            ValueError, r"execution failed project/app\.py: RuntimeError: boom"
        ):
            run_file(path, SHA2, sources=self.sources)
        with self.assertRaisesRegex(ValueError, r"execution failed program\.py"):
            self.run_source("import sys\nsys.exit(3)\n")
        with self.assertRaisesRegex(ValueError, r"execution failed program\.py: SyntaxError"):
            self.run_source("result = (\n")

    def test_early_exit_is_not_a_completed_run(self):
        for leave in ("sys.exit(0)", "os._exit(0)"):
            source = f'import hashlib, os, sys\nhashlib.sha256(b"abc")\n{leave}\n'
            with self.assertRaisesRegex(ValueError, r"did not complete program\.py"):
                self.run_source(source)

    def test_timeout(self):
        with self.assertRaisesRegex(ValueError, r"timed out program\.py"):
            self.run_source("while True:\n    pass\n", timeout=1)

    def test_writes_stay_in_the_throwaway_copy(self):
        source = (
            'import hashlib, pathlib\npathlib.Path("written.txt").write_text("x")\n'
            'pathlib.Path(__file__).with_name("beside.txt").write_text("x")\n'
            'hashlib.sha256(b"abc")\n'
        )
        path = self.write("program.py", source)
        before = source_files(self.sources.parent)
        cwd = os.getcwd()
        self.assertEqual(run_file(path, SHA2), ["sha256"])
        self.assertEqual(source_files(self.sources.parent), before)
        self.assertEqual(os.getcwd(), cwd)
        self.assertFalse(Path(cwd, "written.txt").exists())

    def test_environment_is_not_inherited(self):
        source = (
            'import hashlib, os, sys\nif "CBOM_BENCH_PROBE" in os.environ:\n'
            '    hashlib.sha256(b"abc")\n'
            'if "cbom_bench_probe_path" in "".join(sys.path):\n    hashlib.sha512(b"abc")\n'
            'if sys.flags.isolated and sys.path[0] == os.getcwd():\n    hashlib.sha384(b"abc")\n'
        )
        probe = {"CBOM_BENCH_PROBE": "1", "PYTHONPATH": "/cbom_bench_probe_path"}
        with mock.patch.dict(os.environ, probe):
            self.assertEqual(self.run_source(source), ["sha384"])

    def test_a_name_passed_to_new_is_resolved_by_the_library(self):
        source = 'import hashlib\nresult = hashlib.new("SHA-256", b"abc").hexdigest()\n'
        self.assertEqual(self.run_source(source), ["sha256"])

    def test_rejects_a_file_outside_the_tree(self):
        path = self.write("program.py", "result = None\n")
        (self.sources / "project").mkdir()
        (self.sources / "project" / "other.py").write_text("result = None\n")
        with self.assertRaises(ValueError):
            run_file(path, SHA2, sources=self.sources / "project")
        with self.assertRaisesRegex(ValueError, "not a source file"):
            run_file(self.sources / "absent.py", SHA2)


class Oracle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "suite"
        self.manifest = generate(self.root, 42)
        self.cases = self.manifest["cases"]

    def find(self, form, group="sha256"):
        return next(
            path
            for path, case in self.cases.items()
            if (case["group"], case["form"]) == (group, form)
        )

    def answers(self, changed):
        """Stand in for the child process. Answer from the truth except where told."""

        def fake(path, vocabulary, timeout=30, *, sources=None):
            name = Path(path).relative_to(sources).as_posix()
            # Only a private snapshot of the verified bytes is ever run.
            self.assertNotIn(self.root, Path(path).parents)
            self.assertEqual(
                hashlib.sha256(Path(path).read_bytes()).hexdigest(),
                self.cases[name]["sha256"],
            )
            return changed.get(name, self.cases[name]["uses"])

        return mock.patch.object(module, "run_file", side_effect=fake)

    def test_disagreement_is_detected(self):
        direct, removed = self.find("direct"), self.find("removed")
        wrong = {
            direct: [],  # static truth claims a call that never ran
            removed: ["sha256"],  # a call ran that static truth does not claim
            self.find("mixed"): ["sha256", "sha512"],
            self.find("alias"): ["sha384"],
        }
        for path, answer in wrong.items():
            with self.subTest(path), self.answers({path: answer}) as runner:
                with self.assertRaisesRegex(
                    ValueError, f"static and runtime answers disagree {path}"
                ):
                    observe(self.root)
                with self.assertRaisesRegex(ValueError, "disagree"):
                    evidence(self.root, execute=True)
                self.assertTrue(runner.called)
        with self.answers({}) as runner:
            self.assertEqual(
                observe(self.root), {path: case["uses"] for path, case in self.cases.items()}
            )
            self.assertEqual(runner.call_count, 24)

    def test_unobserved_file_stays_unknown(self):
        direct, removed = self.find("direct"), self.find("removed")
        with self.answers({direct: None, removed: None}):
            self.assertIsNone(observe(self.root)[direct])
            report = evidence(self.root, execute=True)
        self.assertEqual(
            report["coverage"]["executed"], {"positive": 11, "negative": 55, "unknown": 6}
        )
        for row in report["records"]:
            if row["role"] == "executed" and row["path"] in (direct, removed):
                self.assertEqual((row["status"], row["verifier"]), ("unknown", RUNNER))
        # The static roles do not depend on what could be run.
        self.assertEqual(report["coverage"]["uses"], evidence(self.root)["coverage"]["uses"])

    def test_shared_static_mistake_is_caught_by_running(self):
        # A generator and a verifier that agreed on a wrong answer would pass
        # static verification. Stand in for that with altered verified truth.
        mistakes = {self.find("wrapper"): [], self.find("unused"): ["sha256"]}
        for path, uses in mistakes.items():
            manifest = json.loads(json.dumps(self.manifest))
            manifest["cases"][path]["uses"] = uses
            with self.subTest(path), mock.patch.object(
                module, "verified_manifest", return_value=manifest
            ):
                with self.assertRaisesRegex(
                    ValueError, f"static and runtime answers disagree {path}"
                ):
                    observe(self.root)

    def test_nothing_runs_when_verification_fails(self):
        marker = self.root.parent / "executed"
        text = f'import pathlib\npathlib.Path({str(marker)!r}).write_text("x")\nresult = None\n'
        digest = hashlib.sha256(text.encode()).hexdigest()

        def change_source(root, cases, path):
            (root / "sources" / path).write_text(text)

        def change_source_and_digest(root, cases, path):
            # The manifest follows the source, so only the closed language objects.
            change_source(root, cases, path)
            cases[path]["sha256"] = digest

        def change_truth(root, cases, path):
            cases[path]["uses"] = ["sha256"]

        changes = {
            "changed source": change_source,
            "unsupported fixture syntax": change_source_and_digest,
            "incorrect truth": change_truth,
        }
        for index, (message, change) in enumerate(changes.items()):
            root = self.root.parent / f"broken{index}"
            manifest = generate(root, 42)
            self.assertEqual(manifest, self.manifest)
            change(root, manifest["cases"], self.find("comment"))
            (root / "manifest.json").write_text(json.dumps(manifest))
            with self.subTest(message), mock.patch.object(module, "run_file") as runner:
                with self.assertRaisesRegex(ValueError, message):
                    observe(root)
                with self.assertRaisesRegex(ValueError, message):
                    evidence(root, execute=True)
                runner.assert_not_called()
            # The real runner is never reached either.
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                observe(root)
            self.assertFalse(marker.exists())
        # The marker would have appeared had the altered file run.
        run_file(self.root.parent / "broken0" / "sources" / self.find("comment"), SHA2)
        self.assertTrue(marker.exists())

    def test_source_changed_after_verification_does_not_run(self):
        file = self.root / "sources" / self.find("comment")
        verified = module.verified_manifest

        def verify_then_change(root):
            manifest = verified(root)
            file.write_text('raise SystemExit("ran unverified bytes")\n')
            return manifest

        with (
            mock.patch.object(module, "verified_manifest", side_effect=verify_then_change),
            mock.patch.object(module, "run_file") as runner,
        ):
            with self.assertRaisesRegex(ValueError, "changed source"):
                observe(self.root)
            runner.assert_not_called()


class CommandLine(unittest.TestCase):
    def test_verify_execute(self):
        cli = [sys.executable, "-m", "cbom_bench", "verify"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "suite"
            generate(root, 42)

            def run(*flags):
                return subprocess.run(
                    [*cli, str(root), *flags], capture_output=True, text=True, check=False
                )

            plain = run()
            self.assertEqual(json.loads(plain.stdout), {"verified": 24})
            self.assertEqual(
                json.loads(run("--execute").stdout),
                {"verified": 24, "executed": 24, "workload": WORKLOAD},
            )
            exported = run("--evidence")
            self.assertEqual(json.loads(exported.stdout), evidence(root))
            self.assertNotIn("workload", exported.stdout)
            executed = json.loads(run("--evidence", "--execute").stdout)
            self.assertEqual(executed, evidence(root, execute=True))
            self.assertEqual(executed["workload"], WORKLOAD)
            self.assertEqual(
                executed["coverage"]["executed"],
                {"positive": 12, "negative": 60, "unknown": 0},
            )
            # Without the flag nothing changed, and a broken suite still stops both.
            self.assertEqual(run().stdout, plain.stdout)
            self.assertEqual(run("--evidence").stdout, exported.stdout)
            file = next((root / "sources").iterdir())
            file.write_text("import os\nresult = os.getcwd()\n")
            for flags in ((), ("--execute",), ("--evidence", "--execute")):
                failed = run(*flags)
                self.assertEqual(failed.returncode, 2)
                self.assertIn("changed source", failed.stderr)
                self.assertEqual(failed.stdout, "")


if __name__ == "__main__":
    unittest.main()
