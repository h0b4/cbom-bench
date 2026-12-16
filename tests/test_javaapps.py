import hashlib
import json
import subprocess
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from cbom_bench import apps
from cbom_bench.generate import generate
from cbom_bench.score import score_verified
from cbom_bench.suites import javaapps
from cbom_bench.suites.javaapps import verify
from cbom_bench.suites.javaapps.generate import build
from cbom_bench.verify import verified_manifest


def has_jdk():
    try:
        compiler = Path(verify.jdk()).with_name("javac")
        version = subprocess.check_output([compiler, "-version"], text=True)
        return int(version.split()[1].split(".")[0]) >= 17
    except (ValueError, IndexError, OSError, subprocess.CalledProcessError):
        return False


requires_jdk = unittest.skipUnless(has_jdk(), "the Java workload requires JDK 17 or newer")


@requires_jdk
class JavaApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "suite"
        cls.manifest = generate(cls.root, 42, javaapps.ID)
        cls.verified = verified_manifest(cls.root)

    def test_workload(self):
        self.assertEqual(self.verified, self.manifest)
        cases = self.verified["cases"]
        self.assertEqual(len(cases), 1500)
        self.assertEqual({pair["name"] for pair in apps.pairs(cases)},
                         {"retarget", "remove", "equivalent", "latent"})
        traits, used = Counter(), set()
        for project, case in cases.items():
            self.assertTrue(2 <= len(case["files"]) <= 6)
            self.assertIn(f"{javaapps.ROOT}/{project}/Main.java", case["files"])
            self.assertTrue(set(case["uses"]) <= set(case["present"]))
            self.assertTrue(set(case["unknown"]["present"]).isdisjoint(case["traits"]))
            used.update(case["uses"])
            for labels in case["traits"].values():
                traits.update(labels)
        self.assertEqual(used, set(javaapps.VOCABULARY))
        self.assertEqual(set(traits), set(apps.TRAITS) - {"unselected"})
        for trait, count in traits.items():
            self.assertGreaterEqual(count, 40, trait)

    def test_seed_changes_structure_and_replays(self):
        other = build(7)
        self.assertEqual(other, build(7))
        original = self.manifest["cases"].values()
        changed = sum(a["form"] != b["form"] for a, (_, b) in zip(original, other.values()))
        self.assertGreater(changed, 750)


@requires_jdk
class BrokenJavaApps(unittest.TestCase):
    """Seed 88 starts with twins that use PBKDF2 and have a dead SHA-512 call."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "suite"
        with patch.object(javaapps, "PROJECTS", 2):
            self.manifest = generate(self.root, 88, javaapps.ID)
        self.cases = self.manifest["cases"]
        self.first, self.second = self.cases
        self.case = self.cases[self.first]
        self.folder = self.root / "sources" / self.first
        self.main = self.folder / javaapps.ROOT / self.first / "Main.java"

    def write(self, file, text):
        file.write_text(text)
        path = file.relative_to(self.folder).as_posix()
        self.case["files"][path] = hashlib.sha256(file.read_bytes()).hexdigest()
        self.case["sha256"] = apps.digest(self.case["files"])

    def check(self):
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with patch.object(javaapps, "PROJECTS", 2):
            return verified_manifest(self.root)

    def test_wrong_truth(self):
        for role, algorithm in (
            ("uses", "sha512"), ("uses", "sha224"),
            ("present", "ec"), ("present", "sha512"),
        ):
            wrong = sorted(set(self.case[role]) ^ {algorithm})
            with self.subTest(role=role, algorithm=algorithm), patch.dict(self.case, {role: wrong}):
                with self.assertRaisesRegex(ValueError, "incorrect truth"):
                    self.check()

    def test_wrong_scenario(self):
        for field, value in (
            ("unknown", {"present": [], "uses": []}),
            ("traits", {**self.case["traits"], "sha512": ["direct"]}),
            ("form", "direct"), ("group", "none"), ("pair", 1),
        ):
            with self.subTest(field=field), patch.dict(self.case, {field: value}):
                with self.assertRaisesRegex(ValueError, "invalid scenario"):
                    self.check()

    def test_changed_source_with_stale_then_fresh_digests(self):
        file = self.main.parent / "config" / "NoteItemProfiles.java"
        changed = file.read_text().replace("PBKDF2WithHmacSHA224", "PBKDF2WithHmacSHA256")
        file.write_text(changed)
        with self.assertRaisesRegex(ValueError, "changed source"):
            self.check()
        self.write(file, changed)
        with self.assertRaisesRegex(ValueError, "incorrect truth"):
            self.check()

    def test_extra_file(self):
        (self.folder / "notes.txt").write_text("md5")
        with self.assertRaisesRegex(ValueError, "unexpected input"):
            self.check()

    def test_renamed_project(self):
        self.folder.rename(self.folder.with_name("p000000000000"))
        self.cases["p000000000000"] = self.cases.pop(self.first)
        with self.assertRaisesRegex(ValueError, "seed or project mismatch"):
            self.check()

    def test_identical_twins(self):
        for path in self.case["files"]:
            twin = self.folder.parent / self.second / path.replace(self.first, self.second)
            self.write(self.folder / path, twin.read_text().replace(self.second, self.first))
        with self.assertRaisesRegex(ValueError, "twins do not differ"):
            self.check()

    def test_twins_drift_apart(self):
        self.write(self.main, self.main.read_text() + "// extra line\n" * (verify.DRIFT + 1))
        with self.assertRaisesRegex(ValueError, "twins drift apart"):
            self.check()

    def test_unknown_is_outside_the_score(self):
        verified = self.check()

        def score(role, *extra):
            files = {
                name: {key: case[key] for key in ("sha256", "present", "uses")}
                for name, case in verified["cases"].items()
            }
            files[self.first][role] = [*files[self.first][role], *extra]
            return score_verified(verified, {"suite": javaapps.ID, "files": files})["roles"][role]

        for role in javaapps.ROLES:
            with self.subTest(role=role):
                exact = score(role)
                self.assertEqual((exact["fp"], exact["fn"]), (0, 0))
                unknown = score(role, "hmac")
                self.assertEqual((unknown["fp"], unknown["tn"]), (0, exact["tn"]))
                self.assertEqual(score(role, "ec")["fp"], 1)


@requires_jdk
class JavaVerification(unittest.TestCase):
    project = apps.project_name(javaapps.ID, 42, 0)

    def files(self, body, helper="final class Helper {}"):
        root = f"{javaapps.ROOT}/{self.project}"
        return {
            f"{root}/Main.java": f"""package {self.project};
import java.security.MessageDigest;
import javax.crypto.SecretKeyFactory;
public final class Main {{
    public static void main(String[] args) throws Exception {{
        {body}
    }}
}}
""",
            f"{root}/Helper.java": f"package {self.project};\n{helper}\n",
        }

    def examine(self, *args):
        return verify.examine({self.project: self.files(*args)})[self.project]

    def test_implied_hmac(self):
        case = self.examine('SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");')
        for role in javaapps.ROLES:
            self.assertEqual(case[role], ["pbkdf2", "sha256"])
            self.assertEqual(case["unknown"][role], ["hmac"])
        self.assertNotIn("hmac", case["traits"])

    def test_whole_name_is_unknown_only_when_a_name_flows(self):
        lines = 'String name = "SHA-256"; String old = "SHA-512"; String note = "old MD5"; '
        flowing = self.examine(lines + "MessageDigest.getInstance(name);")
        self.assertEqual(flowing["uses"], ["sha256"])
        self.assertEqual(flowing["unknown"], {"present": ["sha512"], "uses": []})
        self.assertNotIn("sha512", flowing["traits"])
        self.assertEqual(flowing["traits"]["md5"], ["string"])
        fixed = self.examine(lines + 'MessageDigest.getInstance("SHA-256");')
        self.assertEqual(fixed["unknown"], {"present": [], "uses": []})
        self.assertEqual(fixed["traits"]["sha512"], ["string"])

    def test_guard_precedes_execution(self):
        for line in (
            'Class.forName("Main");', 'Runtime.getRuntime().exec("unused");',
            'new java.io.File("unused");', 'new java.net.Socket();', 'Math.random();',
            'MessageDigest md = null; md.<String>getInstance("MD5");',
        ):
            with self.subTest(line=line), patch.object(verify, "execute") as execute:
                with self.assertRaises(ValueError):
                    self.examine(line)
                execute.assert_not_called()

    def test_unsupported_and_undecidable_calls(self):
        for line, error in (
            ('MessageDigest.getInstance("SHA3-512");', "algorithm outside the table"),
            ('String name = "MD5"; if (false) MessageDigest.getInstance(name);', "undecidable call"),
            ('try { MessageDigest.getInstance("missing"); } catch (Exception e) {}', "a JCA call failed"),
        ):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, error):
                self.examine(line)

    def test_compile_and_run_must_succeed(self):
        with self.assertRaisesRegex(ValueError, "broken fixture .*: compile"):
            self.examine("int count = missing;")
        with self.assertRaisesRegex(ValueError, "broken fixture .*: exception"):
            self.examine("throw new Helper();", """
final class Helper extends RuntimeException {
    public String toString() { return null; }
}""")

    def test_failed_or_incomplete_driver_output(self):
        ok = {"project": self.project, "status": "ok", "detail": "", "events": []}
        failed = {**ok, "status": "compile"}
        for code, rows in (
            (0, []), (0, [failed, ok]), (0, [{**ok, "events": {}}]), (1, [ok]), (5, [ok]),
        ):
            with self.subTest(code=code, rows=rows), patch.object(subprocess, "Popen") as launch:
                def start(command, **kwargs):
                    Path(command[-2]).write_text("".join(json.dumps(row) + "\n" for row in rows))
                    process = launch.return_value
                    process.returncode = code
                    process.communicate.return_value = (None, b"")
                    return process

                launch.side_effect = start
                with self.assertRaises(ValueError):
                    self.examine("int count = 0;")
