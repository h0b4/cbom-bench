import ast
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cbom_bench import baseline
from cbom_bench.adapters import scan
from cbom_bench.baseline import keywords
from cbom_bench.evidence import evidence
from cbom_bench.generate import generate
from cbom_bench.score import score
from cbom_bench.suites.crossfile import verify as verifier
from cbom_bench.verify import VECTORS, verify

SUITE = "python-hash-crossfile-v1"
ROLES = ("uses", "provides")
GROUPS = ("sha256", "sha384", "sha512")
SINGLE = ("from_import", "module_import", "alias_import", "removed")


class Crossfile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "suite"
        self.manifest = generate(self.root, 42, SUITE)
        self.cases = self.manifest["cases"]
        self.sources = self.root / "sources"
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

    def text(self, form, group="sha256"):
        return (self.sources / self.find(form, group)).read_text()

    def tampered(self, message, texts, truth=None, removed=()):
        """Change a fresh copy, bind its digests and truth to the change, expect a rejection."""
        root = self.root.parent / f"tampered-{len(list(self.root.parent.iterdir()))}"
        manifest = generate(root, 42, SUITE)
        for path in removed:
            (root / "sources" / path).unlink()
            del manifest["cases"][path]
        for path, text in texts.items():
            file = root / "sources" / path
            file.parent.mkdir(exist_ok=True)
            file.write_text(text)
            manifest["cases"].setdefault(path, {})
        for path, stated in (truth or {}).items():
            manifest["cases"][path].update(stated)
        for path, text in texts.items():
            manifest["cases"][path]["sha256"] = hashlib.sha256(text.encode()).hexdigest()
        (root / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, message):
            verify(root)

    def test_matrix(self):
        self.assertEqual(self.manifest, generate(self.root.parent / "same", 42, SUITE))
        other = generate(self.root.parent / "other", 43, SUITE)
        self.assertTrue(set(self.cases).isdisjoint(other["cases"]))
        self.assertEqual(len(verify(self.root)), 42)
        self.assertEqual(len({path.split("/")[0] for path in self.cases}), 18)
        self.assertEqual(sum(path.endswith("/app.py") for path in self.cases), 18)
        report = score(self.root, self.results)
        self.assertEqual(report["role_accuracy"], 1)
        self.assertEqual((report["pairs_correct"], report["pairs_total"]), (12, 12))
        self.assertEqual([report["roles"][role]["tp"] for role in ROLES], [15, 24])
        self.assertEqual(
            sorted({pair["name"] for pair in report["pairs"]}),
            ["alias_import", "module_import", "removed", "swapped_provider"],
        )
        # Six files for a single-provider pair and nine when a decoy is beside it.
        self.assertEqual(
            sorted(len(pair["paths"]) for pair in report["pairs"]), [4] * 9 + [6] * 3
        )
        for group in GROUPS:
            # No file has both roles. A provider defines and a caller calls.
            for form in (*SINGLE, "decoy_provider", "swapped_provider"):
                app = self.cases[self.find(form, group)]
                provider = self.cases[self.find(form + ".provider", group)]
                self.assertEqual(app["provides"], [])
                self.assertEqual(provider["uses"], [])
                # Usage follows the imported module, also when the call is removed.
                self.assertEqual(
                    app["uses"], [] if form == "removed" else provider["provides"]
                )
            swapped = self.cases[self.find("swapped_provider", group)]["uses"]
            decoy = self.cases[self.find("decoy_provider.decoy", group)]["provides"]
            self.assertEqual(self.cases[self.find("decoy_provider", group)]["uses"], [group])
            self.assertEqual(swapped, decoy)
            self.assertNotEqual(swapped, [group])

    def test_names(self):
        names = set()
        for path in self.cases:
            directory, file = path.split("/")
            self.assertRegex(directory, r"^[0-9a-f]{16}$")
            self.assertRegex(file, r"^(app|m_[0-9a-f]{8})\.py$")
            names.add(file[:-3])
        self.assertTrue(names.isdisjoint(sys.stdlib_module_names))
        self.assertTrue(all(name.isidentifier() for name in names))

    def test_one_change_per_pair(self):
        for group in GROUPS:
            start = self.text("from_import", group).split("\n")
            module = Path(self.find("from_import.provider", group)).name
            provider = self.text("from_import.provider", group)
            bind, function = start[0], start[0].split()[-1]
            self.assertEqual(start[1], f'result = {function}(b"abc")')
            for form in SINGLE:
                # The provider keeps its name and every byte.
                self.assertEqual(Path(self.find(form + ".provider", group)).name, module)
                self.assertEqual(self.text(form + ".provider", group), provider)
            self.assertEqual(self.text("removed", group).split("\n"), [bind, "result = None", ""])
            name = module[:-3]
            self.assertEqual(
                self.text("module_import", group),
                f'import {name}\nresult = {name}.{function}(b"abc")\n',
            )
            alias = self.text("alias_import", group).split("\n")
            symbol = alias[0].split()[-1]
            self.assertEqual(alias[0], f"{bind} as {symbol}")
            self.assertEqual(alias[1], start[1].replace(function, symbol))

            # The swap keeps both providers byte for byte and moves the import.
            self.assertEqual(self.text("decoy_provider", group), "\n".join(start))
            before = Path(self.find("decoy_provider", group)).parent
            after = Path(self.find("swapped_provider", group)).parent
            files = sorted(file.name for file in (self.sources / before).iterdir())
            self.assertEqual(
                files, sorted(file.name for file in (self.sources / after).iterdir())
            )
            self.assertEqual(len(files), 3)
            for file in files[1:]:
                self.assertEqual(
                    (self.sources / before / file).read_bytes(),
                    (self.sources / after / file).read_bytes(),
                )
            self.assertEqual(self.text("decoy_provider.provider", group), provider)
            self.assertEqual(Path(self.find("decoy_provider.provider", group)).name, module)
            other = Path(self.find("decoy_provider.decoy", group)).stem
            self.assertEqual(
                self.text("swapped_provider", group),
                self.text("decoy_provider", group).replace(name, other),
            )
            # Both providers define the one function the caller names.
            self.assertEqual(
                self.text("decoy_provider.decoy", group).split("\n")[1],
                provider.split("\n")[1],
            )

    def test_static_resolution_matches_execution(self):
        """Run each caller beside its siblings. The verifier itself never does."""
        for path, case in self.cases.items():
            if not path.endswith("/app.py"):
                continue
            done = subprocess.run(
                [sys.executable, "-B", "-c", "import app; print(app.result)"],
                cwd=(self.sources / path).parent,
                capture_output=True,
                text=True,
                check=True,
            )
            expected = VECTORS[case["uses"][0]] if case["uses"] else "None"
            self.assertEqual(done.stdout.strip(), expected, case)
        verify(self.root)

    def test_baseline_credits_the_provider_and_never_the_caller(self):
        report = score(self.root, keywords(self.sources, SUITE))
        self.assertEqual(report["scored_roles"], ["uses"])
        self.assertEqual(report["unscored_roles"], ["provides"])
        usage = report["roles"]["uses"]
        # Each of 24 providers names one algorithm and calls nothing at module
        # level, so every match is a false claim. No caller names an algorithm,
        # so all 15 real uses are missed.
        self.assertEqual((usage["tp"], usage["fp"], usage["fn"]), (0, 24, 15))
        self.assertEqual((usage["precision"], usage["recall"]), (0, 0))
        # Only the three callers whose call was removed are exactly right.
        self.assertEqual(usage["exact_files"], 3)
        self.assertEqual(
            {failure["form"] for failure in usage["failures"]},
            {case["form"] for case in self.cases.values()} - {"removed"},
        )
        # Every pair lists a provider.
        self.assertEqual(usage["pairs_correct"], 0)
        for total in ("exact_files", "role_accuracy", "pairs_correct"):
            self.assertIsNone(report[total])

    def test_scan_keeps_project_paths(self):
        scanned = scan(self.sources, baseline.adapter(None), SUITE)
        self.assertEqual(scanned, keywords(self.sources, SUITE))
        self.assertEqual(set(scanned["files"]), set(self.cases))

    def test_roles_are_scored_separately(self):
        # The starting project is part of three pairs.
        self.files[self.find("from_import.provider")]["provides"] = []
        report = score(self.root, self.results)
        self.assertEqual(report["roles"]["uses"]["exact_files"], 42)
        self.assertEqual(report["roles"]["provides"]["fn"], 1)
        self.assertEqual(report["exact_files"], 41)
        self.assertEqual(report["pairs_correct"], 9)
        failed = [pair for pair in report["pairs"] if not all(pair["correct"].values())]
        self.assertEqual(
            [(pair["name"], pair["group"], pair["correct"]) for pair in failed],
            [
                (name, "sha256", {"uses": True, "provides": False})
                for name in ("module_import", "alias_import", "removed")
            ],
        )

    def test_resolving_by_function_name_fails_the_swap(self):
        # A tool that ignores the module claims the same algorithm after the swap.
        for group in GROUPS:
            self.files[self.find("swapped_provider", group)]["uses"] = [group]
        report = score(self.root, self.results)
        self.assertEqual(report["roles"]["provides"]["exact_files"], 42)
        self.assertEqual((report["roles"]["uses"]["fp"], report["roles"]["uses"]["fn"]), (3, 3))
        self.assertEqual(report["pairs_correct"], 9)
        self.assertEqual(
            {pair["name"] for pair in report["pairs"] if not pair["correct"]["uses"]},
            {"swapped_provider"},
        )

    def test_bad_truth(self):
        app, provider = self.find("swapped_provider"), self.find("from_import.provider")
        changes = [
            (app, "uses", []),
            (app, "uses", ["sha256"]),  # the algorithm before the swap
            (app, "provides", self.cases[app]["uses"]),
            (provider, "provides", []),
            (provider, "uses", ["sha256"]),  # defining a function is not a call
            (self.find("removed"), "uses", ["sha256"]),
        ]
        for path, role, value in changes:
            with self.subTest(path=path, role=role, value=value):
                original = self.cases[path][role]
                self.cases[path][role] = value
                (self.root / "manifest.json").write_text(json.dumps(self.manifest))
                with self.assertRaisesRegex(ValueError, "incorrect truth"):
                    verify(self.root)
                self.cases[path][role] = original
        for path, key, value in (
            (app, "form", "decoy_provider"),
            (provider, "form", "from_import.decoy"),
            (provider, "group", "sha384"),
        ):
            with self.subTest(path=path, key=key):
                original = self.cases[path][key]
                self.cases[path][key] = value
                (self.root / "manifest.json").write_text(json.dumps(self.manifest))
                with self.assertRaisesRegex(ValueError, "invalid scenario"):
                    verify(self.root)
                self.cases[path][key] = original

    def test_changed_source_with_matching_truth(self):
        start, start_provider = self.find("from_import"), self.find("from_import.provider")
        decoy_app = self.find("decoy_provider")
        imported, decoy = self.find("decoy_provider.provider"), self.find("decoy_provider.decoy")
        module, other_module = Path(imported).stem, Path(decoy).stem
        other = self.cases[decoy]["provides"][0]
        third = next(name for name in GROUPS if name not in ("sha256", other))
        bind, call = self.text("from_import").split("\n")[:2]
        function = bind.split()[-1]
        provider = self.text("from_import.provider")
        directory = Path(start).parent.as_posix()
        alias, symbol = self.find("alias_import"), self.text("alias_import").split()[5]
        removed, removed_provider = self.find("removed"), self.find("removed.provider")
        changes = {
            "caller imports the other provider": (
                "seed or case mismatch",
                {decoy_app: self.text("swapped_provider")},
                {
                    decoy_app: {"uses": [other], "form": "swapped_provider"},
                    imported: {"form": "swapped_provider.decoy"},
                    decoy: {"form": "swapped_provider.provider"},
                },
            ),
            "provider calls another algorithm": (
                "seed or case mismatch",
                {start_provider: provider.replace("sha256", "sha384")},
                {start_provider: {"provides": ["sha384"]}, start: {"uses": ["sha384"]}},
            ),
            "imported provider calls another algorithm beside its decoy": (
                "seed or case mismatch",
                {imported: provider.replace("sha256", third)},
                {imported: {"provides": [third]}, decoy_app: {"uses": [third]}},
            ),
            "decoy calls another algorithm": (
                "decoy does not match the seed",
                {decoy: self.text("decoy_provider.decoy").replace(other, third)},
                {decoy: {"provides": [third]}},
            ),
            "decoy calls the same algorithm": (
                "a decoy defines the same function for another algorithm",
                {decoy: provider},
                {decoy: {"provides": ["sha256"]}},
            ),
            "the two providers trade algorithms": (
                "seed or case mismatch",
                {imported: self.text("decoy_provider.decoy"), decoy: provider},
                {
                    imported: {"provides": [other]},
                    decoy: {"provides": ["sha256"]},
                    decoy_app: {"uses": [other]},
                },
            ),
            "provider function renamed": (
                "imported function is not defined by its module",
                {start_provider: provider.replace(function, "f_00000000")},
                {},
            ),
            "removed call still needs its import to resolve": (
                "imported function is not defined by its module",
                {removed_provider: provider.replace(function, "f_00000000")},
                {},
            ),
            "function renamed in both files": (
                "identifier does not match the seed",
                {
                    start: self.text("from_import").replace(function, "f_00000000"),
                    start_provider: provider.replace(function, "f_00000000"),
                },
                {},
            ),
            "alias renamed": (
                "identifier does not match the seed",
                {alias: self.text("alias_import").replace(symbol, "g_00000000")},
                {},
            ),
            "module renamed in both files": (
                "identifier does not match the seed",
                {
                    start: self.text("from_import").replace(module, "m_00000000"),
                    f"{directory}/m_00000000.py": provider,
                },
                {f"{directory}/m_00000000.py": self.cases[start_provider]},
                [start_provider],
            ),
            "import of a module that is nowhere": (
                "imported module is not a sibling file",
                {start: self.text("from_import").replace(module, "m_00000000")},
                {},
            ),
            "import of a module that is in another directory": (
                "imported module is not a sibling file",
                {start: self.text("swapped_provider")},
                {start: {"uses": [other]}},
            ),
            "import of the standard library": (
                "unsupported line",
                {start: 'from hashlib import sha256\nresult = sha256(b"abc")\n'},
                {},
            ),
            "provider calls its own function": (
                "unsupported provider",
                {start_provider: provider + call + "\n"},
                {start_provider: {"uses": ["sha256"]}},
            ),
            "provider names another algorithm in a comment": (
                "unsupported provider",
                {start_provider: provider + "# hashlib.sha512\n"},
                {},
            ),
            "provider binds the constructor under another name": (
                "unsupported provider",
                {
                    start_provider: f"from hashlib import sha384 as sha256\ndef {function}(data):\n"
                    "    return sha256(data).hexdigest()\n"
                },
                {start_provider: {"provides": ["sha384"]}, start: {"uses": ["sha384"]}},
            ),
            "third provider": (
                "unsupported project",
                {f"{Path(decoy_app).parent.as_posix()}/m_00000000.py": provider},
                {f"{Path(decoy_app).parent.as_posix()}/m_00000000.py": self.cases[imported]},
            ),
            "sibling that shadows the standard library": (
                "unsupported provider",
                {f"{directory}/hashlib.py": "def sha256(data):\n    return None\n"},
                {f"{directory}/hashlib.py": self.cases[start_provider]},
            ),
            "decoy added beside a single provider": (
                "seed or case mismatch",
                {f"{directory}/{other_module}.py": self.text("decoy_provider.decoy")},
                {f"{directory}/{other_module}.py": self.cases[decoy]},
            ),
            "file outside a project": (
                "unexpected path",
                {"app.py": "result = None\n"},
                {"app.py": self.cases[removed]},
            ),
            "provider missing": ("unsupported project", {}, {}, [start_provider]),
            # Its files are gone and the empty directory left behind is refused.
            "project missing": ("unexpected input", {}, {}, [start, start_provider]),
            "removed call restored": (
                "seed or case mismatch",
                {removed: self.text("from_import")},
                {removed: {"uses": ["sha256"]}},
            ),
            "another import style in place": (
                "seed or case mismatch",
                {self.find("module_import"): self.text("from_import")},
                {},
            ),
            "module import with the call removed": (
                "unknown scenario",
                {self.find("module_import"): f"import {module}\nresult = None\n"},
                {self.find("module_import"): {"uses": []}},
            ),
            "call of the unaliased name": (
                "unknown scenario",
                {alias: self.text("alias_import").split("\n")[0] + "\n" + call + "\n"},
                {},
            ),
            "extra statement in the caller": (
                "unsupported line",
                {start: self.text("from_import") + "print(result)\n"},
                {},
            ),
            "second call in the caller": (
                "unknown scenario",
                {start: self.text("from_import") + call + "\n"},
                {},
            ),
        }
        for name, (message, texts, truth, *removed) in changes.items():
            with self.subTest(name):
                self.tampered(message, texts, truth, *removed)
        (self.sources / "extra.py").write_text("result = None\n")
        with self.assertRaisesRegex(ValueError, "source set"):
            verify(self.root)
        (self.sources / "extra.py").unlink()
        (self.sources / directory / "extra.py").write_text(provider)
        with self.assertRaisesRegex(ValueError, "source set"):
            verify(self.root)

    def test_verifier_is_independent(self):
        tree = ast.parse(Path(verifier.__file__).read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [alias.name for alias in node.names]
            self.assertFalse([name for name in names if "generate" in name])
            # It reads fixtures as text and never runs or imports them.
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, ("exec", "eval", "__import__", "import_module"))

    def test_invalid_submissions(self):
        path = self.find("from_import")
        for change in (
            {"suite": "python-hash-semantics-v1"},
            {"roles": []},
            {"roles": ["uses", "uses"]},
            {"roles": ["imports"]},
            {"roles": ["uses"]},  # rows still carry the other role
            {"extra": 1},
        ):
            with self.assertRaises(ValueError):
                score(self.root, {**self.results, **change})
        for key, value in (("uses", ["md5"]), ("provides", None), ("sha256", "stale")):
            bad = {**self.files, path: {**self.files[path], key: value}}
            with self.assertRaises(ValueError):
                score(self.root, {"suite": SUITE, "files": bad})
        missing = {name: row for name, row in self.files.items() if name != path}
        for files in (missing, {**self.files, "app.py": self.files[path]}):
            with self.assertRaisesRegex(ValueError, "exactly one result"):
                score(self.root, {"suite": SUITE, "files": files})
        with self.assertRaises(ValueError):
            score(self.root, self.files)

    def test_evidence(self):
        result = evidence(self.root)
        self.assertEqual(result["verified"], 42)
        self.assertEqual(
            result["coverage"]["uses"], {"positive": 15, "negative": 111, "unknown": 0}
        )
        self.assertEqual(
            result["coverage"]["provides"], {"positive": 24, "negative": 102, "unknown": 0}
        )
        # Whether a call ran, or a provider is reachable, stays outside the score.
        self.assertEqual(
            result["coverage"]["executed"], {"positive": 0, "negative": 0, "unknown": 126}
        )
        self.assertEqual(set(result["coverage"]), {"uses", "provides", "executed"})
        self.assertTrue(
            all(
                record["verifier"] == "cbom_bench.suites.crossfile.verify.inspect"
                for record in result["records"]
                if record["role"] != "executed"
            )
        )


if __name__ == "__main__":
    unittest.main()
