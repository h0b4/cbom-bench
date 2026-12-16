"""Synthetic scanner output only. No scanner installs or rules required."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench.inputs import parse_json
from scanners import cbomkit, cdxgen, hoba, hoba_screen, semgrep

LIBRARIES = ("md5", "sha1", "sha256", "sha384", "sha512")
NESTED = ["first/app.py", "second/app.py"]

NAMES = ["a.py", "b.py"]
EXPECTED = {"a.py": {"uses": ["sha256", "sha384"]}, "b.py": {"uses": []}}
VARIANTS = [
    "SHA-384",
    "sha256",
    "SHA-256",
    "SHA-224",
    "SHA-512/224",
    "SHA-512/256",
    "SHA3-256",
]


def inventory(variants, path):
    return {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": variant,
                "cryptoProperties": {"assetType": "algorithm"},
                "evidence": {"occurrences": [{"location": path}] if path else []},
            }
            for variant in variants
        ],
    }


def kit(variants=VARIANTS, path="sources/a.py", count=2, suffix="", names=NAMES, **options):
    log = (
        f"Found project module '' [2 .py files]\nScanned 1 python projects\n"
        f"Scanned {count} files with 8 lines\nWrote cbom cbom.json with {len(variants)} findings"
    )
    bom = inventory(variants, path)
    if not variants:
        del bom["components"]
    return cbomkit.rows(bom, log + suffix, names, "/tmp/sources", **options)


def cdx(variants=VARIANTS, path="./a.py", count=2, suffix="", names=NAMES, **options):
    log = "Creating reachables slice for .\nCreating usages slice for .\nValidating BOM  valid"
    usages = {"objectSlices": [{"fileName": name} for name in names[:count]]}
    return cdxgen.rows(
        inventory(variants, path), log + suffix, names, "/tmp/sources",
        usages=usages, reachables=[], **options,
    )


def grep(variants=VARIANTS, path="/tmp/sources/a.py", count=2, suffix="", names=NAMES, **options):
    result = {
        "errors": [],
        "paths": {"scanned": names[:count]},
        "results": [
            {"path": path, "check_id": "test." + variant} for variant in variants
        ],
    }
    log = (
        "Scan completed successfully.\n"
        f"Ran 3 rules on {len(names)} files: {len(variants)} findings."
    )
    return semgrep.rows(result, log + suffix, names, "/tmp/sources", **options)


class ExternalScanners(unittest.TestCase):
    def test_specific_file_claims(self):
        for parse in (kit, cdx, grep):
            with self.subTest(parse=parse):
                self.assertEqual(parse(), EXPECTED)
                self.assertEqual(parse([]), {name: {"uses": []} for name in NAMES})

    def test_incomplete_or_unknown(self):
        for parse in (kit, cdx, grep):
            for options in (
                {"count": 1},
                {"path": "wrong/a.py"},
                {"path": "missing.py"},
                {"suffix": "\nfailed"},
                {"suffix": "\ntimeout"},
            ):
                with (
                    self.subTest(parse=parse, options=options),
                    self.assertRaises(ValueError),
                ):
                    parse(**options)
            with self.assertRaisesRegex(ValueError, "unresolved"):
                parse(["SHA-2"])

    def test_a_java_error_class_in_the_log_stops_the_run(self):
        for parse in (kit, cdx):
            for line in ("java.lang.IllegalStateException: boom", "java.lang.OutOfMemoryError"):
                with self.subTest(parse=parse, line=line), self.assertRaises(ValueError):
                    parse(suffix="\n" + line)

    def test_cbomkit_counts_occurrences_as_findings(self):
        """The action logs one finding for each occurrence, not for each asset."""
        bom = inventory(["SHA-256"], "sources/a.py")
        bom["components"][0]["evidence"]["occurrences"].append({"location": "sources/b.py"})
        log = (
            "Found project module '' [2 .py files]\nScanned 1 python projects\n"
            "Scanned 2 files with 8 lines\nWrote cbom cbom.json with {} findings"
        )
        self.assertEqual(
            cbomkit.rows(bom, log.format(2), NAMES, "/tmp/sources"),
            {"a.py": {"uses": ["sha256"]}, "b.py": {"uses": ["sha256"]}},
        )
        with self.assertRaisesRegex(ValueError, "incomplete"):
            cbomkit.rows(bom, log.format(1), NAMES, "/tmp/sources")

    def test_project_assets(self):
        for parse in (kit, cdx):
            with self.assertRaisesRegex(ValueError, "project-level"):
                parse(path=None)

    def test_semgrep_rejects_errors_and_skips(self):
        log = "Scan completed successfully. Ran 3 rules on 2 files: 0 findings."
        clean = {"errors": [], "paths": {"scanned": NAMES}, "results": []}
        self.assertEqual(set(semgrep.rows(clean, log, NAMES)), set(NAMES))
        for key in ("errors", "skipped", "skipped_rules"):
            result = {"errors": [], "paths": {"scanned": NAMES}, "results": []}
            (result["paths"] if key == "skipped" else result)[key] = [{"path": "a.py"}]
            with self.assertRaises(ValueError):
                semgrep.rows(result, log, NAMES)
        # The log counted findings that the document no longer holds.
        with self.assertRaisesRegex(ValueError, "incomplete"):
            semgrep.rows(clean, log.replace("0 findings", "5 findings"), NAMES)

    def test_semgrep_keeps_an_unknown_truncation_in_one_token(self):
        for name in ("SHA-512-t", "SHA-512.256", "sha512/t"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                grep([name])
        self.assertEqual(grep(["sha-512-256"])["a.py"], {"uses": []})

    def test_hoba_rejects_chunk_errors_and_missing_chunks(self):
        chunk = {"skipped": "", "error": ""}
        result = {
            "tool": "hoba-sec",
            "stats": {"files_scanned": 1, "files_skipped": {}, "chunks_failed": 0, "chunks": 1},
            "files": [{"file": "a.py"}],
            "occurrences": [],
            "chunks": [chunk],
        }
        self.assertEqual(hoba.rows(result), {"a.py": {"uses": []}})
        for chunks in ([{**chunk, "error": "scan failed"}], [], [chunk, chunk]):
            with self.subTest(chunks=chunks), self.assertRaisesRegex(ValueError, "incomplete"):
                hoba.rows({**result, "chunks": chunks})

    def test_screen_output_with_a_repeated_key_is_refused(self):
        text = '{"tool": "hoba-sec", "files": 1, "signs": [1], "signs": []}'
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_json(text)

    def test_suite_vocabulary(self):
        names = ["SHA-1", "md5", "MD-5", "sha_1", "SHA-224", "SHA512_256", "SHA3-256"]
        for parse in (kit, cdx, grep):
            with self.subTest(parse=parse):
                self.assertEqual(parse(names)["a.py"]["uses"], [])
                self.assertEqual(
                    parse(names, vocabulary=LIBRARIES)["a.py"]["uses"], ["md5", "sha1"]
                )
                self.assertEqual(parse(["SHA-2"], vocabulary=("md5",))["a.py"]["uses"], [])
                for unknown in ("SHA-25X", "SHA-512/t"):
                    with self.assertRaisesRegex(ValueError, "unrecognised"):
                        parse([unknown])
        self.assertEqual(
            grep(["sample.weak-md5", "sample.weak-sha1"], vocabulary=LIBRARIES)["a.py"]["uses"],
            ["md5", "sha1"],
        )
        with self.assertRaisesRegex(ValueError, "unresolved"):
            grep(["sample.md5-or-sha1"], vocabulary=LIBRARIES)

    def test_nested_paths(self):
        for parse in (kit, cdx, grep):
            for prefix in ("", "./", "sources/", "/tmp/sources/"):
                with self.subTest(parse=parse, prefix=prefix):
                    self.assertEqual(
                        parse(["SHA-1"], path=prefix + NESTED[1], names=NESTED, vocabulary=LIBRARIES),
                        {NESTED[0]: {"uses": []}, NESTED[1]: {"uses": ["sha1"]}},
                    )
            for bad in ("app.py", "other/app.py", "/else/first/app.py", "../first/app.py"):
                with self.subTest(parse=parse, path=bad), self.assertRaisesRegex(ValueError, "unmapped"):
                    parse(["SHA-256"], path=bad, names=NESTED)

    def test_cbomkit_keeps_project_roots_separate(self):
        def scan(output, command, env):
            project = Path(env["GITHUB_WORKSPACE"])
            self.assertEqual(sorted(p.name for p in project.iterdir()), ["app.py", "lib.py"])
            cbom = Path(env["CBOMKIT_OUTPUT_DIR"])
            cbom.mkdir(parents=True)
            algorithm = "md5" if project.name == "first" else "sha1"
            (cbom / "cbom.json").write_text(json.dumps(inventory([algorithm], "app.py")))
            return (
                "Found project module '' [2 .py files]\nScanned 1 python projects\n"
                "Scanned 2 files with 8 lines\nWrote cbom cbom.json with 1 findings"
            )

        with tempfile.TemporaryDirectory() as temp, patch("scanners.cbomkit.run", scan):
            sources = Path(temp) / "sources"
            for name in NESTED:
                (sources / name).parent.mkdir(parents=True)
                (sources / name).touch()
                (sources / name).with_name("lib.py").touch()
            adapter = cbomkit.adapter(Path(temp) / "raw", tools=temp, vocabulary=LIBRARIES)
            self.assertEqual(
                adapter(sources),
                {
                    "first/app.py": {"uses": ["md5"]}, "first/lib.py": {"uses": []},
                    "second/app.py": {"uses": ["sha1"]}, "second/lib.py": {"uses": []},
                },
            )

    def test_hoba_tags_and_paths(self):
        tags = [
            {"file": "sources/first/app.py", "tag": "sha1"},
            {"file": "first/app.py", "tag": "md5"},
            {"file": "/tmp/sources/first/app.py", "tag": "sha2",
             "variants": ["SHA-384"], "detail": {"algorithm": "SHA-384"}},
            {"file": "second/app.py", "tag": "sha2",
             "variants": ["SHA-224"], "detail": {"algorithm": "SHA-224"}},
            {"file": "second/app.py", "tag": "sha3"},
        ]
        result = {
            "tool": "hoba-sec",
            "files": [{"file": "/tmp/sources/" + name} for name in NESTED],
            "stats": {"files_scanned": 2, "files_skipped": {}, "chunks_failed": 0},
            "occurrences": tags,
        }
        screen = {"tool": "hoba-sec", "files": 2, "signs": tags}
        for parse, args in (
            (hoba.rows, {"result": result, "names": NESTED}),
            (hoba_screen.rows, {"result": screen, "names": NESTED}),
        ):
            with self.subTest(parse=parse):
                options = {**args, "directory": "/tmp/sources"}
                expected = {NESTED[0]: {"uses": ["md5", "sha1", "sha384"]}, NESTED[1]: {"uses": []}}
                self.assertEqual(parse(**options, vocabulary=LIBRARIES), expected)
                self.assertEqual(parse(**options)[NESTED[0]]["uses"], ["sha384"])
                with patch.dict(tags[0], file="app.py"), self.assertRaises(ValueError):
                    parse(**options)
                invalid = {"variants": ["other"], "detail": {"algorithm": "other"}}
                with patch.dict(tags[2], invalid), self.assertRaisesRegex(ValueError, "unrecognised"):
                    parse(**options)
        with self.assertRaisesRegex(ValueError, "invalid Hoba file"):
            hoba.rows(result, names=NESTED + ["third/app.py"], directory="/tmp/sources")
