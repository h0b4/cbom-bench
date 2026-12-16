import hashlib
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from cbom_bench import apps
from cbom_bench.adapters import scan
from cbom_bench.baseline import adapter
from cbom_bench.generate import generate
from cbom_bench.score import score_verified
from cbom_bench.suites import pyapps
from cbom_bench.suites.pyapps import verify
from cbom_bench.suites.pyapps.generate import build
from cbom_bench.verify import verified_manifest

APP = """import hashlib
import hmac
from vault import seal, stamp

LEGACY = False


def md5_label(data):
    return "plain"


def main():
    payload = b"record"
    seal(payload, "sha" + str(384))
    stamp(payload)
    md5_label(payload)
    hmac.new(b"key", payload, hashlib.sha512).hexdigest()
    if LEGACY:
        hashlib.md5(payload)
    print("rc4 is retired")


if __name__ == "__main__":
    main()
"""

VAULT = """import hashlib
from hashlib import blake2b

# sha1 was used before the migration
DES_KEY_SIZE = 8


def seal(data, method):
    return hashlib.new(method, data).hexdigest()


def stamp(data):
    return hashlib.sha256(data).hexdigest()


def unused(data):
    return hashlib.sha224(data).hexdigest()
"""

EXPECTED = {
    "group": "hashlib+hmac",
    "form": "direct+cross-file+constructed+dead-call+comment+string+identifier",
    "present": ["hmac", "md5", "sha224", "sha256", "sha384", "sha512"],
    "uses": ["hmac", "sha256", "sha384", "sha512"],
    "unknown": {"present": ["blake2b"], "uses": []},
    "traits": {
        "hmac": ["direct"], "sha256": ["cross-file"], "sha384": ["constructed", "cross-file"],
        "sha512": ["direct"], "md5": ["dead-call"], "sha224": ["dead-call"],
        "des": ["identifier"], "rc4": ["string"], "sha1": ["comment"],
    },
}


class PythonApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "suite"
        cls.manifest = generate(cls.root, 42, pyapps.ID)
        cls.verified = verified_manifest(cls.root)

    def test_workload(self):
        self.assertEqual(self.verified, self.manifest)
        cases = self.verified["cases"]
        self.assertEqual(len(cases), 2400)
        names = Counter(pair["name"] for pair in verify.pairs(cases))
        self.assertEqual(set(names), {"equivalent", "latent", "remove", "retarget"})
        self.assertGreaterEqual(min(names.values()), 100)
        traits, used, groups = Counter(), Counter(), Counter()
        for project, case in cases.items():
            self.assertTrue(set(case["uses"]) <= set(case["present"]))
            self.assertTrue(2 <= len(case["files"]) <= 9)
            self.assertIn(pyapps.ENTRY, case["files"])
            self.assertTrue(set(case["unknown"]["present"]).isdisjoint(case["traits"]))
            used.update(case["uses"])
            groups.update(case["group"].split("+"))
            for labels in case["traits"].values():
                traits.update(labels)
        self.assertEqual(set(used), set(apps.VOCABULARY))
        self.assertGreaterEqual(min(used.values()), 20)
        self.assertGreaterEqual(min(groups[g] for g in ("hashlib", "hmac", "cryptography", "pycryptodome")), 300)
        for trait in apps.TRAITS:
            self.assertGreaterEqual(traits[trait], 100, trait)
        hard = sum(traits[t] for t in ("flow", "flow-cross-file", "constructed"))
        self.assertGreaterEqual(hard * 4, used.total())

    def test_seed_changes_structure(self):
        original = list(self.manifest["cases"].values())
        other = [case for _, case in build(43).values()]
        self.assertGreater(sum(a["form"] != b["form"] for a, b in zip(original, other)), 1200)
        self.assertEqual(build(43), build(43))

    def test_keyword_baseline_is_scored_on_presence_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims = scan(
                self.root / "sources", adapter(Path(tmp), vocabulary=pyapps.VOCABULARY, roles=pyapps.ROLES), pyapps.ID
            )
        report = score_verified(self.verified, claims)
        self.assertEqual(report["scored_roles"], ["present"])
        present = report["roles"]["present"]
        # Spelling finds nearly every literal call and every decoy.
        self.assertGreater(present["recall"], 0.9)
        self.assertLess(present["precision"], 0.75)
        self.assertEqual(present["traits"]["constructed"]["found"], 0)
        self.assertEqual(present["traits"]["string"]["claimed"], present["traits"]["string"]["negatives"])
        self.assertLess(present["pairs_correct"], present["pairs_total"] // 2)


class DerivedCase(unittest.TestCase):
    def derive(self, app=APP, vault=VAULT):
        return verify.derive({"app.py": app, "vault.py": vault})

    def test_roles_unknowns_and_traits(self):
        self.assertEqual(self.derive(), EXPECTED)

    def test_selected_branch_is_a_use(self):
        case = self.derive(APP.replace("LEGACY = False", "LEGACY = True"))
        self.assertIn("md5", case["uses"])
        self.assertEqual(case["traits"]["md5"], ["direct"])

    def test_removed_call_leaves_only_what_is_written(self):
        case = self.derive(APP.replace("    stamp(payload)\n", ""))
        self.assertNotIn("sha256", case["uses"])
        self.assertEqual(case["traits"]["sha256"], ["dead-call"])

    def test_own_function_named_like_an_algorithm_is_a_fake(self):
        case = self.derive(APP.replace("md5_label", "rc4_label").replace("        hashlib.md5(payload)\n", "        pass\n"))
        self.assertNotIn("md5", case["present"])
        self.assertEqual(case["traits"]["rc4"], ["fake-api", "identifier", "string"])

    def test_debatable_answers_are_unknown(self):
        table = VAULT.replace("DES_KEY_SIZE = 8", 'NAMES = {"old": "sha1", "next": "sha3_256"}')
        case = self.derive(vault=table)
        # The run builds its name, so a name-shaped string may be one it could be given.
        self.assertEqual(case["unknown"]["present"], ["blake2b", "sha1", "sha3_256"])
        self.assertNotIn("sha3_256", case["traits"])
        fixed = self.derive(vault=table.replace("hashlib.new(method, data)", "hashlib.sha384(data)"))
        self.assertEqual(fixed["traits"]["sha3_256"], ["string"])
        derived = self.derive(vault=VAULT.replace(
            "return hashlib.sha256(data).hexdigest()", 'return hashlib.pbkdf2_hmac("sha256", data, b"salt", 10).hex()'
        ).replace("hmac.new", "hmac.new"), app=APP.replace(
            "    hmac.new(b\"key\", payload, hashlib.sha512).hexdigest()\n", "    hashlib.sha512(payload)\n"
        ).replace("import hmac\n", ""))
        self.assertIn("pbkdf2", derived["uses"])
        self.assertEqual(derived["unknown"], {"present": ["blake2b", "hmac"], "uses": ["hmac"]})

    def test_what_cannot_be_decided_is_rejected(self):
        broken = {
            "raise": APP.replace('    print("rc4 is retired")', '    raise ValueError("stop")'),
            "outside call": APP.replace("    stamp(payload)\n", "    open('x')\n"),
            "unknown import": APP.replace("import hmac\n", "import hmac\nimport subprocess\n"),
            "rebound library": APP.replace("LEGACY = False", "LEGACY = False\nhashlib = None"),
            "library as a value": APP.replace("    stamp(payload)\n", "    stamp(hashlib)\n"),
            "constructor as a value": APP.replace("    stamp(payload)\n", "    make = hashlib.new\n"),
            "name outside the model": APP.replace('"sha" + str(384)', '"whirlpool"'),
            "dead call without a literal": VAULT.replace("hashlib.sha224(data)", "hashlib.new(data, data)"),
            "endless loop": APP.replace("    stamp(payload)\n", "    while True:\n        pass\n"),
            "non-ascii": APP.replace("rc4 is retired", "rc4 is retiré"),
        }
        for name, text in broken.items():
            files = {"app.py": text, "vault.py": VAULT} if name != "dead call without a literal" else {
                "app.py": APP, "vault.py": text,
            }
            with self.subTest(name=name), self.assertRaises((ValueError, SyntaxError)):
                verify.inspect(42, self.named(files, files))

    def named(self, first, second):
        return {apps.project_name(pyapps.ID, 42, 0): first, apps.project_name(pyapps.ID, 42, 1): second}

    def test_twins_must_differ_a_little(self):
        files = {"app.py": APP, "vault.py": VAULT}
        with self.assertRaisesRegex(ValueError, "twins drift apart"):
            verify.inspect(42, self.named(files, files))
        near = {"app.py": APP.replace("LEGACY = False", "LEGACY = True"), "vault.py": VAULT}
        cases = verify.inspect(42, self.named(files, near))
        self.assertEqual([pair["name"] for pair in verify.pairs(cases)], ["remove"])
        far = {"app.py": APP + "\n".join(f"VALUE_{n} = {n}" for n in range(40)) + "\n", "vault.py": VAULT}
        with self.assertRaisesRegex(ValueError, "twins drift apart"):
            verify.inspect(42, self.named(files, far))
        with self.assertRaisesRegex(ValueError, "seed or case mismatch"):
            verify.inspect(43, self.named(files, near))


class BrokenPythonApps(unittest.TestCase):
    """Run the real manifest checks on one hand-written pair."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.names = [apps.project_name(pyapps.ID, 42, index) for index in range(2)]
        texts = [
            {"app.py": APP, "vault.py": VAULT},
            {"app.py": APP.replace("LEGACY = False", "LEGACY = True"), "vault.py": VAULT},
        ]
        truth = [
            EXPECTED,
            {
                **EXPECTED,
                "form": "direct+cross-file+constructed+dead-call+comment+string+identifier",
                "present": EXPECTED["present"], "uses": sorted([*EXPECTED["uses"], "md5"]),
                "traits": {**EXPECTED["traits"], "md5": ["direct"]},
            },
        ]
        self.cases = {}
        for index, name in enumerate(self.names):
            self.cases[name] = {**json.loads(json.dumps(truth[index])), "index": index, "pair": 0, "files": {}}
            for path, text in texts[index].items():
                self.write(name, path, text)
        self.first = self.names[0]

    def write(self, project, path, text):
        file = self.root / "sources" / project / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        case = self.cases[project]
        case["files"][path] = hashlib.sha256(text.encode()).hexdigest()
        case["sha256"] = apps.digest(case["files"])

    def check(self):
        manifest = {"suite": pyapps.ID, "seed": 42, "cases": self.cases}
        (self.root / "manifest.json").write_text(json.dumps(manifest))
        return verified_manifest(self.root)

    def test_valid_pair(self):
        self.assertEqual(len(self.check()["cases"]), 2)

    def test_incorrect_truth(self):
        case = self.cases[self.first]
        changes = {
            "uses gains a dead call": lambda: case.update(uses=sorted([*case["uses"], "sha224"])),
            "uses loses a call": lambda: case.update(uses=[a for a in case["uses"] if a != "sha384"]),
            "present gains a comment": lambda: case.update(present=sorted([*case["present"], "sha1"])),
            "present loses dead code": lambda: case.update(present=[a for a in case["present"] if a != "sha224"]),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                saved = json.loads(json.dumps(case))
                change()
                with self.assertRaisesRegex(ValueError, "incorrect truth"):
                    self.check()
                case.clear()
                case.update(saved)

    def test_invalid_scenario(self):
        case = self.cases[self.first]
        changes = {
            "unknown dropped": lambda: case.update(unknown={"present": [], "uses": []}),
            "trait level": lambda: case["traits"].update(sha384=["cross-file", "flow"]),
            "decoy kind": lambda: case["traits"].update(sha1=["string"]),
            "decoy dropped": lambda: case["traits"].pop("rc4"),
            "form": lambda: case.update(form="direct"),
            "group": lambda: case.update(group="hashlib"),
            "pair": lambda: case.update(pair=1),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                saved = json.loads(json.dumps(case))
                change()
                with self.assertRaisesRegex(ValueError, "invalid scenario|incorrect truth"):
                    self.check()
                case.clear()
                case.update(saved)

    def test_changed_source_with_fresh_digests(self):
        self.write(self.first, "app.py", APP.replace("    stamp(payload)\n", ""))
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            self.check()

    def test_changed_source_with_stale_digests(self):
        (self.root / "sources" / self.first / "vault.py").write_text(VAULT + "\n# md5\n")
        with self.assertRaisesRegex(ValueError, "changed source"):
            self.check()

    def test_extra_and_missing_files(self):
        extra = self.root / "sources" / self.first / "notes.py"
        extra.write_text("VALUE = 1\n")
        with self.assertRaisesRegex(ValueError, "changed source"):
            self.check()
        extra.unlink()
        (self.root / "sources" / self.first / "README.md").write_text("md5\n")
        with self.assertRaisesRegex(ValueError, "unexpected input"):
            self.check()

    def test_renamed_project(self):
        folder = self.root / "sources" / self.first
        folder.rename(folder.with_name("p000000000000"))
        self.cases["p000000000000"] = self.cases.pop(self.first)
        with self.assertRaisesRegex(ValueError, "seed or case mismatch"):
            self.check()

    def test_unknown_is_outside_the_score(self):
        verified = self.check()

        def score(*extra):
            files = {
                name: {"sha256": case["sha256"], "present": [*case["present"], *extra], "uses": case["uses"]}
                for name, case in verified["cases"].items()
            }
            return score_verified(verified, {"suite": pyapps.ID, "files": files})["roles"]["present"]

        exact, with_unknown = score(), score("blake2b")
        self.assertEqual((exact["fp"], exact["fn"]), (0, 0))
        self.assertEqual(with_unknown["fp"], 0)
        self.assertEqual(with_unknown["tn"], exact["tn"])
        self.assertEqual(score("sha1")["fp"], 2)


if __name__ == "__main__":
    unittest.main()
