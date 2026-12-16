import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from cbom_bench import apps
from cbom_bench.adapters import scan
from cbom_bench.baseline import adapter
from cbom_bench.generate import generate
from cbom_bench.score import score_verified
from cbom_bench.suites import pyhard
from cbom_bench.suites.pyhard import verify
from cbom_bench.suites.pyhard.generate import HASHES, build
from cbom_bench.verify import verified_manifest

# Record every hashlib and hmac construction of a real run, then print the names.
TRACER = """
import hashlib, hmac, json, os, runpy, sys
sys.path.insert(0, os.getcwd())
seen = set()
def wrap(function, name):
    def traced(*args, **kwargs):
        seen.add(name)
        return function(*args, **kwargs)
    return traced
names = %r
real_new, real_hmac = hashlib.new, hmac.new
def new(name, *args, **kwargs):
    seen.add(name)
    return real_new(name, *args, **kwargs)
def keyed(key, msg=None, digestmod=None):
    seen.update(("hmac", digestmod))
    return real_hmac(key, msg, digestmod)
for name in names:
    setattr(hashlib, name, wrap(getattr(hashlib, name), name))
hashlib.new, hmac.new = new, keyed
runpy.run_path("app.py", run_name="__main__")
print("TRACE " + json.dumps(sorted(seen)))
""" % (HASHES,)


class HardPythonApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "suite"
        cls.manifest = generate(cls.root, 42, pyhard.ID)
        cls.verified = verified_manifest(cls.root)

    def test_workload(self):
        self.assertEqual(self.verified, self.manifest)
        cases = self.verified["cases"]
        self.assertEqual(len(cases), pyhard.PROJECTS)
        names = Counter(pair["name"] for pair in verify.pairs(cases))
        self.assertGreaterEqual(names["retarget"], 250)
        self.assertGreaterEqual(min(names[name] for name in ("equivalent", "remove", "latent")), 30)
        traits, used, hard = Counter(), Counter(), 0
        for case in cases.values():
            self.assertTrue(set(case["uses"]) <= set(case["present"]))
            self.assertTrue(set(case["unknown"]["present"]).isdisjoint(case["traits"]))
            self.assertTrue(2 <= len(case["files"]) <= 6)
            used.update(case["uses"])
            for labels in case["traits"].values():
                traits.update(labels)
            hard += bool(set(case["present"]) - set(case["uses"]))
        for trait in apps.TRAITS:
            self.assertGreaterEqual(traits[trait], 100, trait)
        self.assertGreaterEqual(len(used), 20)
        # More than a third of the projects hold an algorithm that never runs.
        self.assertGreaterEqual(hard * 3, len(cases))

    def test_seed_changes_structure_and_replays(self):
        other = build(43)
        self.assertEqual(other, build(43))
        original = list(self.manifest["cases"].values())
        changed = sum(a["uses"] != b["uses"] for a, b in zip(original, (case for _, case in other.values())))
        self.assertGreater(changed, 500)

    def test_a_real_run_invokes_what_the_verifier_derived(self):
        cases = self.verified["cases"]
        plain = [name for name, case in sorted(cases.items()) if case["group"] in ("hashlib", "hmac", "hashlib+hmac")]
        self.assertGreaterEqual(len(plain), 300)
        for name in plain[:120]:
            done = subprocess.run(
                [sys.executable, "-I", "-B", "-c", TRACER], cwd=self.root / "sources" / name,
                capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"},
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            trace = json.loads(done.stdout.rsplit("TRACE ", 1)[1])
            self.assertEqual(trace, cases[name]["uses"], name)

    def test_keyword_baseline_cannot_follow_a_computation(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims = scan(
                self.root / "sources", adapter(Path(tmp), vocabulary=pyhard.VOCABULARY, roles=pyhard.ROLES), pyhard.ID
            )
        present = score_verified(self.verified, claims)["roles"]["present"]
        self.assertLess(present["exact_files"], 20)
        self.assertLess(present["pairs_correct"], 10)
        self.assertEqual(present["traits"]["constructed"]["found"], 0)


class BrokenHardPythonApps(unittest.TestCase):
    """The manifest checks on a copy of the real suite with one thing wrong."""

    @classmethod
    def setUpClass(cls):
        cls.built = build(42)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cases = {}
        for name, (files, intent) in self.built.items():
            self.cases[name] = {**json.loads(json.dumps(intent)), "files": {}}
            for path, data in files.items():
                self.write(name, path, data.decode())
        self.first = apps.project_name(pyhard.ID, 42, 0)
        self.second = apps.project_name(pyhard.ID, 42, 1)

    def write(self, project, path, text):
        file = self.root / "sources" / project / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        case = self.cases[project]
        case["files"][path] = hashlib.sha256(text.encode()).hexdigest()
        case["sha256"] = apps.digest(case["files"])

    def check(self):
        (self.root / "manifest.json").write_text(json.dumps({"suite": pyhard.ID, "seed": 42, "cases": self.cases}))
        return verified_manifest(self.root)

    def test_incorrect_truth(self):
        case = self.cases[self.first]
        spare = next(name for name in HASHES if name not in case["present"] and name not in case["unknown"]["present"])
        changes = {
            "uses gains": lambda: case.update(uses=sorted([*case["uses"], spare])),
            "uses loses": lambda: case.update(uses=case["uses"][1:]),
            "present gains": lambda: case.update(present=sorted([*case["present"], spare])),
            "traits": lambda: case["traits"].update({case["uses"][0]: ["chain", "constructed"]}),
            "form": lambda: case.update(form="plain"),
            "group": lambda: case.update(group="none"),
            "pair": lambda: case.update(pair=7),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                saved = json.loads(json.dumps(case))
                change()
                with self.assertRaisesRegex(ValueError, "incorrect truth|invalid scenario"):
                    self.check()
                case.clear()
                case.update(saved)

    def test_the_twins_answer_is_not_this_ones(self):
        retarget = next(pair for pair in verify.pairs(self.cases) if pair["name"] == "retarget")
        first, second = retarget["paths"]
        for path in self.cases[second]["files"]:
            self.write(first, path, (self.root / "sources" / second / path).read_text())
        with self.assertRaisesRegex(ValueError, "twins drift apart|incorrect truth"):
            self.check()

    def test_changed_source(self):
        file = self.root / "sources" / self.first / "app.py"
        text = file.read_text()
        file.write_text(text + "\n# md5\n")
        with self.assertRaisesRegex(ValueError, "changed source"):
            self.check()
        self.write(self.first, "app.py", text + "\nEXTRA = 1\nOTHER = 2\n")
        with self.assertRaisesRegex(ValueError, "twins drift apart"):
            self.check()

    def test_project_count_and_names(self):
        folder = self.root / "sources" / self.first
        folder.rename(folder.with_name("p000000000000"))
        self.cases["p000000000000"] = self.cases.pop(self.first)
        with self.assertRaisesRegex(ValueError, "seed or case mismatch"):
            self.check()
        for count in (0, 1, 1001):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "expected whole twin pairs, at most 1000"):
                verify.inspect(42, {f"p{index}": {} for index in range(count)})


class Twins(unittest.TestCase):
    def test_one_short_edit_on_one_line(self):
        base = {"app.py": "LIMIT = 4\nNAME = 'a'\n", "other.py": "VALUE = 1\n"}
        self.assertTrue(verify.near(base, {**base, "app.py": "LIMIT = 7\nNAME = 'a'\n"}))
        self.assertFalse(verify.near(base, base))
        self.assertFalse(verify.near(base, {**base, "app.py": "LIMIT = 7\nNAME = 'b'\n"}))
        self.assertFalse(verify.near(base, {"app.py": "LIMIT = 7\nNAME = 'a'\n", "other.py": "VALUE = 2\n"}))
        self.assertFalse(verify.near(base, {**base, "app.py": "LIMIT = 4\nNAME = 'a'\nMORE = 1\n"}))
        self.assertFalse(verify.near(base, {"app.py": base["app.py"]}))
        self.assertFalse(verify.near(base, {**base, "app.py": "LIMIT = 44444444444444444444\nNAME = 'a'\n"}))


if __name__ == "__main__":
    unittest.main()
