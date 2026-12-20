"""The model adapter on a suite whose projects divide into components, with a scripted model."""

import json
import re
import shutil
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from cbom_bench.generate import generate
from cbom_bench.suites import pyrepo
from cbom_bench.verify import verified_manifest
from cbom_bench.workflow import execute, hints
from scanners import _slice, llm


class Oracle:
    """Answers from the verified manifest, so only the adapter's own handling is under test."""

    def __init__(self, cases, mode="full"):
        self.cases, self.mode, self.calls = cases, mode, []

    def __call__(self, settings, system, prompt):
        self.calls.append((system, prompt))
        parts = re.search(r"^Components: (.*)\.$", prompt, re.M).group(1).split(", ")
        # The request never names the repository. Find it by the files it shows.
        shown = dict(re.findall(r"^----- (\S+) -----\n(.*?)\n\n(?=----- |\Z)", prompt, re.M | re.S))
        key = next(
            key for key, files in self.sources.items()
            if all(files[path].rstrip() == text for path, text in shown.items())
        )
        rows = {}
        for part in parts:
            case = self.cases[f"{key}/{part}"]
            if self.mode == "compact":
                unused = sorted(set(case["present"]) - set(case["uses"]))
                rows[part] = {"used": case["uses"], "unused": unused}
            else:
                rows[part] = {"present": case["present"], "uses": case["uses"]}
            if self.mode in ("sparse", "compact") and not case["present"]:
                del rows[part]
        if self.mode == "stranger":
            rows["third_party/nobody-1.0"] = {"present": ["md5"], "uses": []}
        if self.mode == "slash":
            rows = {f"{part}/": row for part, row in rows.items()}
        return json.dumps(rows), {"input_tokens": len(prompt) // 4, "output_tokens": 20, "cost_usd": 0.001}


class RepositoryModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = Path(tmp.name)
        cls.root = cls.tmp / "suite"
        generate(cls.root, 42, pyrepo.ID, limit=4)
        cls.verified = verified_manifest(cls.root)
        cls.names = [pyrepo.repository_name(42, index) for index in range(4)]
        cls.sources = {name: cls.read(cls.root / "sources" / name) for name in cls.names}
        # One repository of a hundred files, on its own, for the slice.
        big = cls.tmp / "big"
        generate(big, 42, pyrepo.ID, limit=82)
        cls.large = pyrepo.repository_name(42, 80)
        cls.big = cls.tmp / "one" / "sources"
        shutil.copytree(big / "sources" / cls.large, cls.big / cls.large)
        cls.big_cases = {
            key: case for key, case in verified_manifest(big)["cases"].items() if key.startswith(cls.large + "/")
        }
        cls.big_sources = {cls.large: cls.read(cls.big / cls.large)}

    @staticmethod
    def read(directory):
        return {path.relative_to(directory).as_posix(): path.read_text() for path in directory.rglob("*.py")}

    def oracle(self, mode="full", cases=None, sources=None):
        model = Oracle(cases or self.verified["cases"], mode)
        model.sources = sources or self.sources
        return model

    def run_suite(self, model, **options):
        out = Path(tempfile.mkdtemp(dir=self.tmp)) / "out"
        with mock.patch.dict(llm.BACKENDS, {"claude": model}):
            module = types.SimpleNamespace(
                __name__="scanners.llm", NAME=llm.NAME, CLAIMS=llm.CLAIMS, adapter=llm.adapter,
                identity=lambda **_: {"name": "scripted"}, reported=llm.reported, CONCURRENT=True,
            )
            score = execute(self.root, pyrepo.ID, module, options, out, None, 1, 1, manifest=self.verified)
        return score, out

    def test_one_request_per_repository_answers_for_every_component(self):
        model = self.oracle()
        score, out = self.run_suite(model, jobs=2)
        self.assertEqual(score["exact_files"], len(self.verified["cases"]))
        self.assertEqual(len(model.calls), 4)
        record = json.loads((out / "attempt.json").read_text())
        for name in self.names:
            told = record["projects"][name]["reported"]
            self.assertEqual((told["requests"], told["cost_usd"]), (1, 0.001))
            shown = json.loads((out / "raw" / name / "shown.jsonl").read_text())
            self.assertEqual((shown["read"], shown["sent"], shown["paths"]), ("whole", shown["files"], None))
        self.assertEqual(record["scanner"]["reported"]["requests"], 4)
        self.assertAlmostEqual(record["scanner"]["reported"]["cost_usd"], 0.004)
        for system, prompt in model.calls:
            self.assertIn("An algorithm belongs to the component whose file holds the call", system)
            self.assertIn("main.py is the entry point", system)
            self.assertIn("All 10 files follow.", prompt)
            # The model is told nothing that the sources do not say: no repository name, no answers.
            self.assertFalse(any(name in system + prompt for name in self.names))
            self.assertNotIn("manifest", system + prompt)
            self.assertEqual(prompt.count("\n----- ") + prompt.startswith("----- "), 10)

    def test_a_component_left_out_holds_nothing(self):
        for mode in ("sparse", "slash"):
            score, _ = self.run_suite(self.oracle(mode))
            self.assertEqual(score["exact_files"], len(self.verified["cases"]), mode)

    def test_a_shortened_component_name_is_taken_when_it_fits_one(self):
        names = ["app", "third_party/tool-1.2", "third_party/tool-2.0", "third_party/lamp-0.3"]
        for written, meant in (
            ("third_party/lamp-0.3/", "third_party/lamp-0.3"), ("lamp-0.3", "third_party/lamp-0.3"),
            ("lamp", "third_party/lamp-0.3"), ("tool-2.0", "third_party/tool-2.0"),
            ("tool", "tool"), ("lamp-0.4", "lamp-0.4"), ("app", "app"),
        ):
            self.assertEqual(llm._component(written, names), meant, written)
        row = {"present": ["md5"], "uses": []}
        read = llm.parse(json.dumps({"lamp": row}), names, pyrepo.VOCABULARY, pyrepo.ROLES, sparse=True)
        self.assertEqual(read[0]["third_party/lamp-0.3"], row)
        # Two releases carry the name, so nobody can say which was meant.
        self.assertIsNone(llm.parse(json.dumps({"tool": row}), names, pyrepo.VOCABULARY, pyrepo.ROLES, sparse=True))
        # Two wordings for one component would let the later one silently replace the earlier.
        both = json.dumps({"lamp": row, "third_party/lamp-0.3": {"present": [], "uses": []}})
        self.assertIsNone(llm.parse(both, names, pyrepo.VOCABULARY, pyrepo.ROLES, sparse=True))

    def test_compact_prompt(self):
        model = self.oracle("compact")
        score, _ = self.run_suite(model, prompt="compact")
        self.assertEqual(score["exact_files"], len(self.verified["cases"]))
        self.assertIn('{"<component>":{"used":[],"unused":[]}}', model.calls[0][0])
        self.assertLess(len(model.calls[0][0]), len(llm.REPOSITORY))

    def test_a_component_nobody_listed_is_no_answer(self):
        model = self.oracle("stranger")
        out = Path(tempfile.mkdtemp(dir=self.tmp)) / "out"
        module = types.SimpleNamespace(
            __name__="scanners.llm", NAME=llm.NAME, CLAIMS=llm.CLAIMS, adapter=llm.adapter,
            identity=lambda **_: {"name": "scripted"}, reported=llm.reported,
        )
        with mock.patch.dict(llm.BACKENDS, {"claude": model}):
            with self.assertRaisesRegex(ValueError, "no readable answer"):
                execute(self.root, pyrepo.ID, module, {}, out, None, 1, 1, manifest=self.verified)
        self.assertEqual(len(model.calls), llm.ATTEMPTS)
        self.assertEqual(json.loads((out / "attempt.json").read_text())["outcome"], "failed")
        self.assertFalse((out / "claims.json").exists())

    def adapter(self, model, output, **options):
        with mock.patch.dict(llm.BACKENDS, {"claude": model}):
            return llm.adapter(output, **{**hints(pyrepo.ID), **options})

    def test_slice_sends_what_names_cryptography_and_the_way_to_it(self):
        model = self.oracle(cases=self.big_cases, sources=self.big_sources)
        out = Path(tempfile.mkdtemp(dir=self.tmp))
        rows = self.adapter(model, out, read="slice")(self.big)
        directory = self.big / self.large
        files = {path.relative_to(directory).as_posix(): path.read_text() for path in directory.rglob("*.py")}
        self.assertEqual(set(rows), {f"{self.large}/{path}" for path in files})
        shown = json.loads((out / "shown.jsonl").read_text())
        self.assertEqual((shown["files"], shown["read"]), (100, "slice"))
        self.assertLess(shown["sent"], 50)
        prompt = model.calls[0][1]
        self.assertIn(f"{shown['sent']} of 100 files follow.", prompt)
        sent = set(shown["paths"])
        self.assertEqual(sent, set(re.findall(r"^----- (\S+) -----$", prompt, re.M)))
        # Every file that holds an answer is sent, and every component is still asked about.
        for key, case in self.big_cases.items():
            self.assertIn(key.partition("/")[2], prompt.splitlines()[0])
            if case["present"]:
                held = [path for path in case["files"] if _slice.LIBRARIES.search(files[path])]
                self.assertTrue(held and set(held) <= sent, key)
        # The scripted model answers from the truth, so the folded rows hold it.
        for key, case in self.big_cases.items():
            found = {role: set() for role in ("present", "uses")}
            for path in case["files"]:
                for role in found:
                    found[role] |= set(rows[f"{self.large}/{path}"][role])
            self.assertEqual({role: sorted(ids) for role, ids in found.items()},
                             {role: case[role] for role in found}, key)

    def test_a_repository_beyond_the_window_fails(self):
        model = self.oracle(cases=self.big_cases, sources=self.big_sources)
        out = Path(tempfile.mkdtemp(dir=self.tmp))
        with self.assertRaisesRegex(ValueError, "characters of source and the window is 1000"):
            self.adapter(model, out, window=1000)(self.big)
        self.assertEqual(model.calls, [])

    def test_options(self):
        with self.assertRaisesRegex(ValueError, "read must be whole or slice"):
            llm.adapter(self.tmp, **hints(pyrepo.ID), read="some")
        with self.assertRaisesRegex(ValueError, "briefed or compact"):
            llm.adapter(self.tmp, **hints(pyrepo.ID), prompt="plain")
        with self.assertRaisesRegex(ValueError, "only apply to a suite with components"):
            llm.adapter(self.tmp, **{**hints(pyrepo.ID), "split": None}, read="slice")
        with mock.patch.object(llm, "_version", return_value="1.0"):
            self.assertNotIn("read", llm.identity(backend="claude"))
            told = llm.identity(backend="claude", read="slice", window="5000")
        self.assertEqual((told["read"], told["window"]), ("slice", 5000))


class Slice(unittest.TestCase):
    FILES = {
        "main.py": "import sys\nfrom deps import LOCKED\nsys.path[:0] = LOCKED\nfrom app import run\nrun()\n",
        "deps.py": 'LOCKED = ("third_party/alpha-1.0",)\n',
        "app/__init__.py": "from .steps import first\nfrom . import idle\n\n\ndef run():\n    return first()\n",
        "app/steps.py": "from alpha import relay\nfrom .flags import ENABLED\n\n\ndef first():\n    return relay() if ENABLED else None\n",
        "app/flags.py": "ENABLED = True\n",
        "app/idle.py": "def nothing():\n    return 1\n",
        "app/words.py": "def md5_label():\n    return 'label'\n",
        "third_party/alpha-1.0/alpha/__init__.py": "from alpha.inner import work\n\n\ndef relay():\n    return work()\n",
        "third_party/alpha-1.0/alpha/inner.py": "import hashlib\n\n\ndef work():\n    return hashlib.sha256(b'').digest()\n",
        "third_party/alpha-1.0/alpha/spare.py": "def spare():\n    return 2\n",
        "third_party/beta-2.0/beta/__init__.py": "from Crypto.Hash import SHA1\n",
        "third_party/gamma-0.1/gamma/__init__.py": "def broken(:\n",
    }

    def test_keep(self):
        kept = _slice.keep(self.FILES, pyrepo.VOCABULARY)
        self.assertEqual(kept, {
            "main.py", "deps.py",  # the top of the repository
            "app/__init__.py", "app/steps.py", "third_party/alpha-1.0/alpha/__init__.py",  # the way to the call
            "third_party/alpha-1.0/alpha/inner.py",  # the call
            "app/flags.py", "app/idle.py",  # imported by a file on the way
            "app/words.py",  # spells an id, in an identifier
            "third_party/beta-2.0/beta/__init__.py",  # names a library, though nothing imports it
        })

    def test_a_constructor_handed_on_is_followed_to_its_caller(self):
        files = {
            "main.py": "from app import run\nrun()\n",
            "app/__init__.py": "import hashlib\nfrom alpha import relay\n\n\ndef run():\n    return relay(hashlib.sha1)\n",
            "third_party/alpha-1.0/alpha/__init__.py": "from beta import finish\n\n\ndef relay(make):\n    return finish(make)\n",
            "third_party/beta-1.0/beta/__init__.py": "from beta.last import close\n\n\ndef finish(make):\n    return close(make)\n",
            "third_party/beta-1.0/beta/last.py": "def close(make):\n    return make(b'').digest()\n",
            "third_party/beta-1.0/beta/other.py": "def other():\n    return 3\n",
        }
        self.assertEqual(_slice.keep(files, pyrepo.VOCABULARY), set(files) - {"third_party/beta-1.0/beta/other.py"})

    def test_imports_resolve_by_path(self):
        edges = _slice.graph(self.FILES)
        self.assertEqual(edges["main.py"], {"deps.py", "app/__init__.py"})
        self.assertEqual(edges["app/steps.py"], {"third_party/alpha-1.0/alpha/__init__.py", "app/flags.py", "app/__init__.py"} - {"app/__init__.py"})
        self.assertEqual(edges["third_party/alpha-1.0/alpha/__init__.py"], {"third_party/alpha-1.0/alpha/inner.py"})
        self.assertEqual(edges["third_party/gamma-0.1/gamma/__init__.py"], set())

    def test_a_dependency_finds_its_own_release_first(self):
        files = {
            "main.py": "import tool\n",
            "third_party/tool-1.0/tool/__init__.py": "from tool.part import a\n",
            "third_party/tool-1.0/tool/part.py": "a = 1\n",
            "third_party/tool-2.0/tool/__init__.py": "from tool.part import a\n",
            "third_party/tool-2.0/tool/part.py": "import hmac\na = 2\n",
        }
        edges = _slice.graph(files)
        self.assertEqual(edges["third_party/tool-2.0/tool/__init__.py"], {"third_party/tool-2.0/tool/part.py"})
        self.assertEqual(edges["third_party/tool-1.0/tool/__init__.py"], {"third_party/tool-1.0/tool/part.py"})


if __name__ == "__main__":
    unittest.main()
