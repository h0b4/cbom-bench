"""Synthetic scanner output only. No scanner installs or rules required."""

import unittest

from scanners import cbomkit, cdxgen, semgrep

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


def kit(variants=VARIANTS, path="sources/a.py", count=2, suffix=""):
    log = (
        f"Found project module '' [2 .py files]\nScanned 1 python projects\n"
        f"Scanned {count} files with 8 lines\nWrote cbom cbom.json with {len(variants)} findings"
    )
    bom = inventory(variants, path)
    if not variants:
        del bom["components"]
    return cbomkit.rows(bom, log + suffix, NAMES)


def cdx(variants=VARIANTS, path="./a.py", count=2, suffix=""):
    log = "Creating reachables slice for .\nCreating usages slice for .\nValidating BOM  valid"
    usages = {"objectSlices": [{"fileName": name} for name in NAMES[:count]]}
    return cdxgen.rows(
        inventory(variants, path), log + suffix, NAMES, usages=usages, reachables=[]
    )


def grep(variants=VARIANTS, path="/tmp/sources/a.py", count=2, suffix=""):
    result = {
        "errors": [],
        "paths": {"scanned": NAMES[:count]},
        "results": [
            {"path": path, "check_id": "test." + variant} for variant in variants
        ],
    }
    log = "Scan completed successfully.\nRan 3 rules on 2 files"
    return semgrep.rows(result, log + suffix, NAMES, "/tmp/sources")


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

    def test_project_assets(self):
        for parse in (kit, cdx):
            with self.assertRaisesRegex(ValueError, "project-level"):
                parse(path=None)

    def test_semgrep_rejects_errors_and_skips(self):
        for key in ("errors", "skipped"):
            result = {"errors": [], "paths": {"scanned": NAMES}, "results": []}
            (result if key == "errors" else result["paths"])[key] = [{"path": "a.py"}]
            with self.assertRaises(ValueError):
                semgrep.rows(
                    result, "Scan completed successfully. Ran 3 rules on 2 files", NAMES
                )
