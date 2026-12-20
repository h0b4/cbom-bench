import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from collections import Counter
from pathlib import Path

from cbom_bench import apps
from cbom_bench.adapters import scan
from cbom_bench.baseline import adapter
from cbom_bench.generate import generate
from cbom_bench.report import read_source
from cbom_bench.score import score_verified
from cbom_bench.suites import pyrepo
from cbom_bench.suites.pyrepo import verify
from cbom_bench.suites.pyrepo.generate import build, render
from cbom_bench.verify import verified_manifest
from cbom_bench.workflow import execute

SAMPLE = 100  # every ten-file repository and ten pairs of a hundred files

# Record every hashlib and hmac call of a real run with the project file that made it.
TRACER = """
import hashlib, hmac, json, os, runpy, sys
root = os.getcwd() + os.sep
seen = set()
def note(*names):
    frame = sys._getframe(2)
    while frame is not None and not frame.f_code.co_filename.startswith(root):
        frame = frame.f_back
    if frame is not None:
        seen.update((frame.f_code.co_filename[len(root):], name) for name in names)
def wrap(function, name):
    def traced(*args, **kwargs):
        note(name)
        return function(*args, **kwargs)
    return traced
real_new, real_keyed, real_pbkdf2, real_scrypt = hashlib.new, hmac.new, hashlib.pbkdf2_hmac, hashlib.scrypt
def new(name, *args, **kwargs):
    note(name)
    return real_new(name, *args, **kwargs)
def keyed(key, msg=None, digestmod=None):
    note("hmac", *([digestmod] if isinstance(digestmod, str) else []))
    return real_keyed(key, msg, digestmod)
def pbkdf2(name, *args, **kwargs):
    note("pbkdf2", name)
    return real_pbkdf2(name, *args, **kwargs)
def scrypt(*args, **kwargs):
    note("scrypt")
    return real_scrypt(*args, **kwargs)
for name in %r:
    setattr(hashlib, name, wrap(getattr(hashlib, name), name))
hashlib.new, hmac.new, hashlib.pbkdf2_hmac, hashlib.scrypt = new, keyed, pbkdf2, scrypt
sys.argv = ["main.py"]
sys.path.insert(0, os.getcwd())
runpy.run_path("main.py", run_name="__main__")
print("TRACE " + json.dumps(sorted(seen)))
""" % (("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b"),)


def texts(files):
    return {path: data.decode() for path, data in files.items()}


class PythonRepositories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = Path(tmp.name)
        cls.root = cls.tmp / "suite"
        cls.manifest = generate(cls.root, 42, pyrepo.ID, limit=SAMPLE)
        cls.verified = verified_manifest(cls.root)

    def copy(self):
        target = Path(tempfile.mkdtemp(dir=self.tmp)) / "suite"
        shutil.copytree(self.root, target)
        return target

    def test_workload(self):
        self.assertEqual(self.verified, self.manifest)
        cases = self.verified["cases"]
        self.assertEqual({case["index"] for case in cases.values()}, set(range(SAMPLE)))
        self.assertEqual({case["group"] for case in cases.values()}, {"10 files", "100 files"})
        held = Counter(trait for case in cases.values() for traits in case["traits"].values() for trait in traits)
        for trait in pyrepo.TRAITS:
            self.assertGreater(held[trait], 0, trait)
        names = Counter(pair["name"] for pair in verify.pairs(cases))
        self.assertEqual(sum(names.values()), SAMPLE // 2)
        for name in ("equivalent", "latent", "remove", "retarget"):
            self.assertGreater(names[name], 3, name)
        # The component that runs an algorithm holds it, and a dependency five deep can be the one.
        self.assertTrue(all(set(case["uses"]) <= set(case["present"]) for case in cases.values()))
        deep = [path for path, case in cases.items() if "depth-5" in case["form"]]
        self.assertTrue(deep and all("/third_party/" in path for path in deep))

    def test_sizes_and_layout(self):
        sizes = Counter()
        for index in range(SAMPLE):
            name = pyrepo.repository_name(42, index)
            files = [path for path in (self.root / "sources" / name).rglob("*") if path.is_file()]
            self.assertEqual(len(files), pyrepo.place(index)[0], name)
            self.assertTrue((self.root / "sources" / name / "main.py").read_text().startswith(pyrepo.HEADER))
            sizes[len(files)] += 1
        self.assertEqual(sizes, {10: 80, 100: 20})
        self.assertEqual(pyrepo.REPOSITORIES, 190)
        self.assertEqual([pyrepo.place(index)[0] for index in (0, 79, 80, 159, 160, 183, 184, 189)],
                         [10, 10, 100, 100, 1000, 1000, 10000, 10000])

    def test_seed_changes_structure_and_replays(self):
        first, again, other = build(7, limit=8), build(7, limit=8), build(8, limit=8)
        self.assertEqual(first, again)
        self.assertNotEqual(set(first), set(other))
        self.assertNotEqual(
            [sorted(intent) for _, intent in first.values()], [sorted(intent) for _, intent in other.values()]
        )

    def test_twins_differ_by_one_line_of_one_file(self):
        for index in range(0, SAMPLE, 2):
            first, second = (texts(render(42, index + twin)[0]) for twin in (0, 1))
            self.assertEqual(set(first), set(second))
            changed = [path for path in first if first[path] != second[path]]
            self.assertEqual(len(changed), 1, index)
            before, after = first[changed[0]].splitlines(), second[changed[0]].splitlines()
            self.assertEqual(len(before), len(after))
            self.assertEqual(sum(a != b for a, b in zip(before, after)), 1)

    def test_a_ladder_holds_the_same_answers_at_every_size(self):
        # Ladder 0 reaches all four sizes. Its first twins are repositories 0, 80, 160 and 184.
        cases = []
        for index in (0, 80, 160, 184):
            files, intent = render(42, index)
            self.assertEqual(len(files), pyrepo.place(index)[0])
            derived = verify.derive(texts(files))
            self.assertEqual(
                derived, {key: {k: v for k, v in case.items() if k not in ("index", "pair")} for key, case in intent.items()}
            )
            cases.append(derived)
        for smaller, larger in zip(cases, cases[1:]):
            verify.ladder(smaller, larger)
            self.assertLess(len(smaller), len(larger))
        holding = [{key for key, case in size.items() if case["present"]} for size in cases]
        self.assertTrue(holding[0] and all(found == holding[0] for found in holding))
        self.assertGreater(len(cases[-1]), 150)

    def test_incorrect_truth(self):
        root = self.copy()
        manifest = json.loads((root / "manifest.json").read_text())
        path = next(path for path, case in sorted(manifest["cases"].items()) if case["uses"])
        manifest["cases"][path]["uses"] = []
        (root / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            verified_manifest(root)
        # An answer moved to the neighbouring component is wrong too.
        manifest = json.loads((self.root / "manifest.json").read_text())
        repository = path.partition("/")[0]
        other = next(key for key in sorted(manifest["cases"]) if key.startswith(repository) and key != path)
        manifest["cases"][other], manifest["cases"][path] = (
            {**manifest["cases"][path], **{k: manifest["cases"][other][k] for k in ("sha256", "files")}},
            {**manifest["cases"][other], **{k: manifest["cases"][path][k] for k in ("sha256", "files")}},
        )
        (root / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            verified_manifest(root)

    def relock(self, root, repository):
        """Swap the lock to the other release of one dependency, with the digests kept honest."""
        manifest = json.loads((root / "manifest.json").read_text())
        lock = root / "sources" / repository / "deps.py"
        vendor = root / "sources" / repository / "third_party"
        locked = [line.strip().strip('",') for line in lock.read_text().splitlines() if "third_party" in line]
        names = Counter(path.name.rpartition("-")[0] for path in vendor.iterdir())
        name = next(name for name, count in names.items() if count == 2)
        was = next(entry for entry in locked if entry.startswith(f"third_party/{name}-"))
        now = next(f"third_party/{path.name}" for path in vendor.iterdir()
                   if path.name.startswith(f"{name}-") and f"third_party/{path.name}" != was)
        lock.write_text(lock.read_text().replace(was, now))
        case = manifest["cases"][f"{repository}/app"]
        case["files"]["deps.py"] = hashlib.sha256(lock.read_bytes()).hexdigest()
        case["sha256"] = apps.digest(case["files"])
        (root / "manifest.json").write_text(json.dumps(manifest))
        return was, now

    def test_changed_source(self):
        cases = self.verified["cases"]
        unlocked = next(path for path, case in sorted(cases.items()) if "unlocked" in case["form"] and case["index"] % 2 == 0)
        repository = unlocked.partition("/")[0]
        root = self.copy()
        lock = root / "sources" / repository / "deps.py"
        lock.write_text(lock.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "changed source"):
            verified_manifest(root)
        # The lock now selects the other release. The stated answers belong to the old lock.
        root = self.copy()
        was, now = self.relock(root, repository)
        self.assertEqual(f"{repository}/{now}", unlocked)
        with self.assertRaisesRegex(ValueError, "incorrect truth|twins drift apart"):
            verified_manifest(root)
        derived = verify.derive({
            path.relative_to(root / "sources" / repository).as_posix(): path.read_text()
            for path in (root / "sources" / repository).rglob("*.py")
        })
        self.assertTrue(derived[now]["uses"] or derived[now]["form"] != cases[unlocked]["form"])
        self.assertEqual(derived[was]["uses"], [])
        self.assertIn("unlocked", derived[was]["form"])

    def test_a_real_run_invokes_what_the_verifier_derived(self):
        cases, ran, plain = self.verified["cases"], 0, 0
        for index in range(SAMPLE):
            repository = pyrepo.repository_name(42, index)
            directory = self.root / "sources" / repository
            done = subprocess.run(
                [sys.executable, "-I", "-B", "-c", TRACER], cwd=directory,
                capture_output=True, text=True, timeout=120, env={"PATH": "/usr/bin:/bin"},
            )
            if done.returncode and any(f"No module named '{name}'" in done.stderr for name in ("Crypto", "cryptography")):
                continue  # a library this machine does not have
            self.assertEqual(done.returncode, 0, done.stderr)
            ran += 1
            seen = {}
            for path, name in json.loads(done.stdout.rsplit("TRACE ", 1)[1]):
                seen.setdefault(f"{repository}/{pyrepo.component(path)}", set()).add(name)
            # The tracer sees hashlib and hmac alone. Where nothing else is imported it must see everything.
            sources = [path.read_text() for path in directory.rglob("*.py")]
            whole = not any("cryptography" in text or "Crypto" in text for text in sources)
            plain += whole
            for key, case in cases.items():
                if key.startswith(repository + "/"):
                    self.assertLessEqual(seen.get(key, set()), set(case["uses"]), key)
                    if whole:
                        self.assertEqual(sorted(seen.get(key, ())), case["uses"], key)
        self.assertGreaterEqual(plain, 5)
        self.assertGreaterEqual(ran, plain)

    def test_keyword_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims = scan(
                self.root / "sources", adapter(Path(tmp), vocabulary=pyrepo.VOCABULARY, roles=pyrepo.ROLES), pyrepo.ID
            )
        self.assertEqual(set(claims["files"]), set(self.verified["cases"]))
        score = score_verified(self.verified, claims)
        self.assertEqual(score["scored_roles"], ["present"])
        present = score["roles"]["present"]
        # Names in comments, strings and identifiers cost precision. A name that arrives from another
        # component is invisible where the call is made, so no twin pair survives.
        self.assertLess(present["precision"], 0.6)
        self.assertGreater(present["recall"], 0.85)
        self.assertEqual(present["traits"]["flow-cross-component"]["found"], 0)
        self.assertEqual(present["traits"]["string"]["claimed"], present["traits"]["string"]["negatives"])
        self.assertEqual(present["pairs_correct"], 0)

    def scanner(self, seen, fail=None):
        """The keyword baseline as an adapter module that notes what each invocation was shown."""
        def factory(output, vocabulary, roles):
            inner = adapter(output, vocabulary=vocabulary, roles=roles)

            def one(directory):
                seen.append(sorted(path.name for path in directory.iterdir()))
                if len(seen) == fail:
                    raise RuntimeError("the tool stopped")
                (output / "requests.txt").write_text("3")
                return inner(directory)
            return one

        return types.SimpleNamespace(
            __name__="tests.fake", NAME="fake", CLAIMS="names", identity=lambda: {"name": "fake"}, adapter=factory,
            reported=lambda raw: {"requests": int((raw / "requests.txt").read_text()), "seconds_median": 2.0},
        )

    def test_every_repository_is_one_invocation(self):
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            score = execute(self.root, pyrepo.ID, self.scanner(seen), {}, out, None, 1, 1, manifest=self.verified)
            record = json.loads((out / "attempt.json").read_text())
        names = [pyrepo.repository_name(42, index) for index in range(SAMPLE)]
        self.assertEqual(sorted(seen), sorted([name] for name in names))
        self.assertEqual(set(record["projects"]), set(names))
        for index, name in enumerate(names):
            row = record["projects"][name]
            self.assertEqual(row["files"], pyrepo.place(index)[0])
            self.assertGreaterEqual(row["seconds"], 0)
            self.assertEqual(row["reported"], {"requests": 3, "seconds_median": 2.0})
            self.assertIn(f"raw/{name}/requests.txt", record["artifacts"])
        # A median belongs to one invocation. Only what adds up is summed.
        self.assertEqual(record["scanner"]["reported"], {"requests": 3 * SAMPLE})
        groups = score["roles"]["present"]["groups"]
        self.assertEqual(list(groups), list(pyrepo.GROUPS))
        self.assertEqual([groups[name]["projects"] for name in pyrepo.GROUPS], [80, 20, 0, 0])
        for key in ("tp", "fp", "fn", "exact"):
            total = score["roles"]["present"]["exact_files" if key == "exact" else key]
            self.assertEqual(sum(group[key] for group in groups.values()), total)
        self.assertEqual(sum(group["cases"] for group in groups.values()), len(self.verified["cases"]))
        ten = groups["10 files"]
        # Every algorithm a component holds is either run, at one depth, or held for one reason.
        held = [name for name in pyrepo.TRAITS if name.startswith("depth-")] + list(pyrepo.LATENT_TRAITS)
        self.assertEqual(sum(ten["traits"].get(name, {}).get("positives", 0) for name in held), ten["tp"] + ten["fn"])

    def test_one_failed_repository_fails_the_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            with self.assertRaisesRegex(RuntimeError, "the tool stopped"):
                execute(self.root, pyrepo.ID, self.scanner([], fail=3), {}, out, None, 1, 1, manifest=self.verified)
            record = json.loads((out / "attempt.json").read_text())
            self.assertEqual(record["outcome"], "failed")
            self.assertFalse((out / "claims.json").exists() or (out / "score.json").exists())

        def stray(directory):
            rows = adapter(directory, vocabulary=pyrepo.VOCABULARY, roles=pyrepo.ROLES)(directory)
            return {**rows, "other/main.py": {"present": []}}

        with self.assertRaisesRegex(ValueError, "confirm every file"):
            scan(self.root / "sources", None, pyrepo.ID, each=lambda project: stray)

    def test_the_explorer_shows_a_component_by_its_own_files(self):
        cases = self.verified["cases"]
        key = next(key for key in sorted(cases) if key.endswith("/app") and len(cases[key]["files"]) > 3)
        repository = self.root / "sources" / key.partition("/")[0]
        text = read_source(repository, cases[key], pyrepo.VOCABULARY, 10 ** 9)
        self.assertEqual(text, apps.source({name: (repository / name).read_text() for name in cases[key]["files"]}))
        self.assertIn("======== main.py\n", text)
        self.assertIn("======== deps.py\n", text)
        self.assertNotIn("third_party/", "".join(line for line in text.splitlines() if line.startswith("=" * 8)))
        cut = read_source(repository, cases[key], pyrepo.VOCABULARY, 1)
        self.assertIn("more files of this case spell no algorithm name", cut)
        for name in cases[key]["files"]:
            spelled = bool(apps.named((repository / name).read_text()) & set(pyrepo.VOCABULARY))
            if spelled:
                self.assertIn(f"======== {name}\n", cut)

    def test_limit_keeps_whole_pairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "whole twin pairs"):
                generate(Path(tmp) / "odd", 42, pyrepo.ID, limit=3)
            small = generate(Path(tmp) / "small", 42, pyrepo.ID, limit=4)
            self.assertEqual({case["index"] for case in small["cases"].values()}, {0, 1, 2, 3})
            self.assertEqual(verified_manifest(Path(tmp) / "small"), small)


if __name__ == "__main__":
    unittest.main()
