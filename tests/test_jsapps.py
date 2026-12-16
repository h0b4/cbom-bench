import hashlib
import json
import os
import shutil
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from cbom_bench import apps
from cbom_bench.generate import generate
from cbom_bench.suites import jsapps
from cbom_bench.suites.jsapps import dialect, runtime, verify
from cbom_bench.suites.jsapps.generate import build
from cbom_bench.verify import verified_manifest

NODE = shutil.which(os.environ.get("CBOM_BENCH_NODE", "node"))


@unittest.skipUnless(NODE, "the JavaScript workload requires Node.js 18 or newer")
class JavaScriptApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "suite"
        cls.manifest = generate(cls.root, 42, jsapps.ID)

    def test_workload(self):
        verified = verified_manifest(self.root)
        self.assertEqual(verified, self.manifest)
        cases = verified["cases"]
        self.assertEqual(len(cases), 1200)
        self.assertEqual(Counter(pair["name"] for pair in verify.pairs(cases)),
                         dict.fromkeys(("retarget", "equivalent", "latent", "remove"), 150))
        traits, used = Counter(), Counter()
        for project, case in cases.items():
            self.assertTrue(set(case["uses"]) <= set(case["present"]))
            self.assertTrue(2 <= len(case["files"]) <= 6)
            self.assertIn(jsapps.ENTRY, case["files"])
            for path in case["files"]:
                text = (self.root / "sources" / project / path).read_text()
                self.assertTrue(10 <= len(text.splitlines()) <= 60)
            used.update(case["uses"])
            for labels in case["traits"].values():
                traits.update(labels)
        self.assertEqual(set(used), set(apps.VOCABULARY))
        self.assertGreaterEqual(min(used.values()), 4)
        for trait in apps.TRAITS:
            self.assertGreaterEqual(traits[trait], 40, trait)
        hard = sum(traits[t] for t in ("flow", "flow-cross-file", "constructed"))
        self.assertGreaterEqual(hard * 3, used.total())

    def test_seed_changes_structure(self):
        original = list(self.manifest["cases"].values())
        # This seed also puts a name from a list under an implied primitive.
        generated = build(18576779)
        other = [case for _, case in generated.values()]
        self.assertGreater(sum(a["form"] != b["form"] for a, b in zip(original, other)), 600)
        self.assertNotEqual([len(c["files"]) for c in original],
                            [len(files) for files, _ in generated.values()])
        for case in other:
            self.assertTrue(set(case["unknown"]["present"]).isdisjoint(case["traits"]))

    def test_missing_node(self):
        with patch.dict(os.environ, {"CBOM_BENCH_NODE": "/missing/node"}):
            with self.assertRaisesRegex(ValueError, "cannot be verified here"):
                verify.inspect(42, {})

    def test_guard(self):
        for line in (
            "const record = require('fs');", "const record = require('../shared');",
            "const record = require('node:child_process');", "import('http');",
            "const record = require('net');", "const record = process.env;",
            "eval('1');", "Function('return 0')();", "globalThis.process.exit();",
            "setTimeout(run, 0);", "async function run() {", "const pattern = /a/;",
            "const algorithm = `sha${process.env}`;", "crypto.randomBytes(1);",
            "crypto['createHash']('sha1');", "crypto.createHash('md5'); crypto.createHash('sha1');",
            "const algorithm = 'sha\\x31';", "const mk = crypto.randomBytes;",
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                dialect.scan({"index.js": f"const crypto = require('node:crypto');\n{line}\n",
                              "helper.js": "'use strict';\n"})

    def test_easiest_event_and_implied_ids(self):
        files = {
            "index.js": """const crypto = require('crypto');
crypto.createHash('sha256');
const algorithm = 'sha256';
crypto.createHash(algorithm);
const output = crypto.pbkdf2Sync(data, 'account', 100, 32, algorithm).toString('hex');
""",
            "helper.js": """/* sha1
and md5 */
const { scryptSync: fallback } = require("node:crypto");
""",
        }
        events = [
            dict(method=method, name="sha256", files=["index.js"], line=line)
            for line, method in ((2, "createHash"), (4, "createHash"), (5, "pbkdf2Sync"))
        ]
        case = verify.derive(0, dialect.scan(files), events)
        self.assertEqual(case["traits"]["sha256"], ["direct"])
        self.assertEqual(case["traits"]["md5"], ["comment"])
        self.assertEqual(case["unknown"], {"present": ["hmac", "scrypt"], "uses": ["hmac"]})
        with self.assertRaisesRegex(ValueError, "non-literal dead"):
            verify.derive(0, dialect.scan(files), events[:1])


@unittest.skipUnless(NODE, "the JavaScript workload requires Node.js 18 or newer")
class BrokenJavaScript(unittest.TestCase):
    """Exercise the real manifest and Node checks on just one pair."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.names = [apps.project_name(jsapps.ID, 42, i) for i in range(2)]
        self.cases = {}
        for index, name in enumerate(self.names):
            algorithm = ("sha256", "sha512")[index]
            self.cases[name] = {
                "index": index, "pair": 0, "group": "node:crypto", "form": "direct+dead-call",
                "present": ["md5", algorithm], "uses": [algorithm],
                "unknown": {"present": [], "uses": []},
                "traits": {"md5": ["dead-call"], algorithm: ["direct"]}, "files": {},
            }
            folder = self.root / "sources" / name
            folder.mkdir(parents=True)
            self.write(name, "index.js", f"""const crypto = require('crypto');
crypto.createHash('{algorithm}');
if (false) {{
  crypto.createHash('md5');
}}
""")
            self.write(name, "helper.js", "'use strict';\n")
        self.first = self.names[0]
        self.source = (self.root / "sources" / self.first / "index.js").read_text()

    def write(self, name, path, text):
        data = text.encode()
        (self.root / "sources" / name / path).write_bytes(data)
        case = self.cases[name]
        case["files"][path] = hashlib.sha256(data).hexdigest()
        case["sha256"] = apps.digest(case["files"])

    def check(self):
        manifest = {"suite": jsapps.ID, "seed": 42, "cases": self.cases}
        (self.root / "manifest.json").write_text(json.dumps(manifest))
        with patch.object(verify, "PROJECTS", 2):
            verified_manifest(self.root)

    def test_wrong_truth(self):
        self.check()
        for key, value in (
            ("uses", []), ("present", ["sha256"]),
            ("unknown", {"present": [], "uses": ["sha1"]}),
            ("traits", {"md5": ["dead-call"], "sha256": ["chain"]}), ("form", "direct"),
        ):
            with self.subTest(key=key), patch.dict(self.cases[self.first], {key: value}):
                with self.assertRaisesRegex(ValueError, "incorrect truth|invalid scenario"):
                    self.check()

    def test_changed_source_with_new_digests(self):
        source = self.source
        for text, error in (
            (source.replace("sha256", "sha384"), "incorrect truth"),
            (source.replace("  crypto", "  // crypto"), "incorrect truth"),
            (source + "crypto.createHash('sha1');\n", "incorrect truth"),
            (source + "crypto.createHash('sha3-384');\n", "unsupported createHash"),
            (source + "const record = require('fs');\n", "forbidden require"),
            (source + "// old format\n" * 6, "twins"),
            (source + "throw new Error('bad input');\n", self.first + ": bad input"),
            (source.replace("'md5'", "algorithm"), "non-literal dead site"),
        ):
            with self.subTest(text=text):
                self.write(self.first, "index.js", text)
                with self.assertRaisesRegex(ValueError, error):
                    self.check()

    def test_forbidden_code_precedes_all_execution(self):
        self.write(self.names[1], "helper.js", "process.exit(1);\n")
        with patch.object(runtime, "run") as execute:
            with self.assertRaisesRegex(ValueError, "unsupported statement"):
                self.check()
            execute.assert_not_called()

    def test_rename(self):
        folder = self.root / "sources" / self.first
        folder.rename(folder.with_name("renamed"))
        self.cases["renamed"] = self.cases.pop(self.first)
        with self.assertRaisesRegex(ValueError, "project name mismatch"):
            self.check()
