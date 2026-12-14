import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cbom_bench import ROLES, USAGE
from cbom_bench.adapters import hoba_rows
from cbom_bench.assets import catalog, catalog_ids, normalize_hash
from cbom_bench.baseline import keywords
from cbom_bench.generate import generate
from cbom_bench.score import score
from cbom_bench.verify import verified_manifest


class AssetCatalog(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def test_registry(self):
        data = catalog()
        self.assertEqual(data["specVersion"], "1.7")
        self.assertEqual(data["bomFormat"], "CycloneDX")
        self.assertEqual(catalog_ids(data), ("sha256", "sha384", "sha512"))
        for bits, component in zip(
            ("256", "384", "512"), data["components"], strict=True
        ):
            self.assertEqual(component["name"], f"SHA-{bits}")
            self.assertEqual(
                component["cryptoProperties"]["algorithmProperties"],
                {
                    "algorithmFamily": "SHA-2",
                    "primitive": "hash",
                    "cryptoFunctions": ["digest"],
                    "parameterSetIdentifier": bits,
                },
            )
            for name in (f"sha{bits}", f"SHA{bits}", f"ShA-{bits}"):
                self.assertEqual(normalize_hash(name).name, component["name"])
        for invalid in (
            "SHA-2",
            "SHA-512/256",
            "SHA3-256",
            "HMAC-SHA-256",
            "sha_256",
            None,
            [],
        ):
            with self.subTest(name=invalid), self.assertRaises(ValueError):
                normalize_hash(invalid)

    def test_v1_replay(self):
        # Pin the original, pre-catalog manifests, including every source digest.
        expected = {
            USAGE: "52979c0499df56ce445d24031855ff2f206f6f16d380082e74b3eb0e5a2bbd60",
            ROLES: "46589aed7adb04d1276232fc522d851ddd37605ef95e34051ee26479ef1326e4",
        }
        data = catalog()
        data["components"].reverse()
        data["components"][0]["name"] = "sha512"
        del data["components"][1]["cryptoProperties"]["algorithmProperties"]
        for suite, digest in expected.items():
            with self.subTest(suite=suite):
                original = self.work / (suite + "-default")
                generate(original, 42, suite)
                root = self.work / suite
                generate(root, 42, suite, cbom=data)
                self.assertEqual(verified_manifest(root), verified_manifest(original))
                self.assertEqual(
                    hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest(),
                    digest,
                )
                claims = keywords(root / "sources", suite)
                self.assertEqual(score(root, claims), score(original, claims))
                self.assertTrue(
                    all(p.suffix == ".py" for p in (root / "sources").iterdir())
                )

    def test_invalid_catalog_creates_no_suite(self):
        root = self.work / "bad"
        for mutate in (
            lambda d: d.update(specVersion="1.6"),
            lambda d: d["properties"][0].update(value="other"),
            lambda d: d["components"].pop(),
            lambda d: d["components"][0].update(name="SHA-2"),
            lambda d: d["components"][0].update(type="library"),
            lambda d: d["components"][0].update(components=[]),
            lambda d: d["components"][0]["cryptoProperties"].update(
                assetType="certificate"
            ),
            lambda d: d["components"].append({**d["components"][0], "name": "sha256"}),
        ):
            data = catalog()
            mutate(data)
            with self.assertRaises(ValueError):
                generate(root, 42, cbom=data)
            self.assertFalse(root.exists())
        for key, value in (
            ("algorithmFamily", "SHA-3"),
            ("primitive", "mac"),
            ("parameterSetIdentifier", "384"),
            ("cryptoFunctions", ["sign"]),
            ("mode", "cbc"),
        ):
            data = catalog()
            data["components"][0]["cryptoProperties"]["algorithmProperties"][key] = (
                value
            )
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                generate(root, 42, cbom=data)
            self.assertFalse(root.exists())

    def test_cli_round_trip(self):
        cli = [sys.executable, "-m", "cbom_bench"]
        path = self.work / "assets.cdx.json"
        path.write_bytes(subprocess.check_output([*cli, "assets"]))
        self.assertEqual(json.loads(path.read_bytes()), catalog())
        root = self.work / "cli"
        subprocess.check_output([*cli, "generate", str(root), "--cbom", str(path)])
        self.assertEqual(len(verified_manifest(root)["cases"]), 24)
        for invalid in ("null", '{"components": [], "components": []}'):
            path.write_text(invalid)
            result = subprocess.run(
                [*cli, "generate", str(self.work / "bad"), "--cbom", str(path)],
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse((self.work / "bad").exists())

    def test_hoba_normalization(self):
        result = {
            "tool": "hoba-sec",
            "stats": {"files_scanned": 1, "files_skipped": {}, "chunks_failed": 0},
            "files": [{"file": "a.py"}],
            "occurrences": [
                {"file": "a.py", "tag": "sha2", "detail": {"algorithm": name}}
                for name in ("SHA-256", "sha256", "SHA384", "SHA-512/256")
            ],
        }
        self.assertEqual(hoba_rows(result), {"a.py": {"uses": ["sha256", "sha384"]}})
        result["occurrences"][0]["detail"]["algorithm"] = "SHA-2"
        with self.assertRaisesRegex(ValueError, "unresolved"):
            hoba_rows(result)
