"""Scanner adapters on project suites. Synthetic tool output only.

Every document here is written by hand in the shape each tool prints. No
scanner, rule pack or classifier is needed, and no rule text is quoted.
"""

import json
import re
import tempfile
import threading
import unittest
from inspect import signature
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from cbom_bench import apps
from scanners import _local, cbomkit, cdxgen, hoba, hoba_screen, keywords_code_only, semgrep

VOCABULARY = apps.VOCABULARY
ROLES = apps.ROLES
# One project of each language, as paths inside the directory a tool is given.
FILES = {
    ".py": ["app.py", "core/keys.py"],
    ".java": ["kq7/Main.java", "kq7/Keys.java"],
    ".js": ["index.js", "keys.js"],
}
LANGUAGE = {".py": "python", ".java": "java", ".js": "javascript"}


def asset(name, *locations, kind="algorithm"):
    return {
        "type": "cryptographic-asset",
        "name": name,
        "cryptoProperties": {"assetType": kind},
        "evidence": {"occurrences": [{"location": location} for location in locations]},
    }


def bom(*components):
    return {"bomFormat": "CycloneDX", "components": list(components)}


def kit_log(extension, files, findings, parsed=None):
    lines = [
        "[main] INFO org.pqca.indexing.IndexingService - Indexing projects ...",
        f"[main] INFO org.pqca.indexing.IndexingService - Found project module '' "
        f"[{files} {extension} files]",
    ]
    if extension == ".java":
        lines += [
            f"[main] INFO org.sonar.java.JavaFrontend - Using ECJ batch to parse "
            f"{files if parsed is None else parsed} Main java source files with batch size 8 KB.",
            "[main] INFO org.sonar.java.SonarComponents - The Java analyzer cannot skip "
            "unchanged files in this context. A full analysis is performed for all files.",
        ]
    lines += [
        f"[main] INFO org.pqca.scanning.ScannerService - Scanned 1 {LANGUAGE[extension]} projects",
        f"[main] INFO org.pqca.Main - Scanned {files} files with 40 lines in 0.4 seconds.",
        f"[main] INFO org.pqca.BomGenerator - Wrote cbom /out/cbom.json with {findings} findings",
    ]
    return "\n".join(lines)


def kit(extension, document, log=None, roles=ROLES, **options):
    names = FILES[extension]
    findings = sum(
        len(c.get("evidence", {}).get("occurrences", [])) for c in document["components"]
    )
    return cbomkit.rows(
        document,
        kit_log(extension, len(names), findings) if log is None else log,
        names,
        "/tmp/p1",
        vocabulary=VOCABULARY,
        roles=roles,
        extensions=(extension,),
        **options,
    )


def cdx(extension, document, roles=ROLES, whole=True, covered=None, log=None):
    names = FILES[extension]
    covered = names if covered is None else covered
    return cdxgen.rows(
        document,
        "Creating reachables slice for /tmp/p1.\nCreating usages slice for /tmp/p1.\n"
        "Validating BOM  valid (js)" if log is None else log,
        names,
        "/tmp/p1",
        usages={"objectSlices": [{"fileName": name} for name in covered]},
        reachables=[],
        vocabulary=VOCABULARY,
        roles=roles,
        whole=whole,
    )


def grep(extension, rules, roles=ROLES, log=None, scanned=None, **extra):
    names = FILES[extension]
    result = {
        "errors": [],
        "paths": {"scanned": [f"/tmp/p1/{name}" for name in names] if scanned is None else scanned},
        "results": [{"path": f"/tmp/p1/{path}", "check_id": rule} for path, rule in rules],
        **extra,
    }
    summary = (
        "Scan completed successfully.\n"
        f"Ran 9 rules on {len(names)} files: {len(rules)} findings."
    )
    return semgrep.rows(
        result, summary if log is None else log, names, "/tmp/p1",
        vocabulary=VOCABULARY, roles=roles,
    )


def findings(extension, occurrences, **changes):
    names = FILES[extension]
    chunk = {"skipped": "", "error": ""}
    result = {
        "tool": "hoba-sec",
        "stats": {
            "files_scanned": len(names), "files_skipped": {}, "chunks_failed": 0,
            "chunks": len(names),
        },
        "files": [{"file": name, "language": LANGUAGE[extension]} for name in names],
        "occurrences": [
            {"file": path, "tag": tag, "detail": detail} for path, tag, detail in occurrences
        ],
        "chunks": [chunk] * len(names),
    }
    result.update(changes)
    return result


def scanned(extension, occurrences, roles=ROLES, **changes):
    return hoba.rows(
        findings(extension, occurrences, **changes), VOCABULARY,
        names=FILES[extension], directory="/tmp/p1", roles=roles,
    )


def screened(extension, signs, roles=ROLES, files=None):
    names = FILES[extension]
    result = {
        "tool": "hoba-sec",
        "files": len(names) if files is None else files,
        "signs": [{"file": path, "tag": tag, "variants": variants} for path, tag, variants in signs],
    }
    return hoba_screen.rows(result, names, VOCABULARY, directory="/tmp/p1", roles=roles)


class Shared(unittest.TestCase):
    def test_language_comes_from_the_suite_extensions(self):
        for extension, name in LANGUAGE.items():
            self.assertEqual(_local.language((extension,)), name)
        for extensions in ((), (".rb",), (".py", ".js")):
            with self.subTest(extensions=extensions), self.assertRaisesRegex(ValueError, "unsupported"):
                _local.language(extensions)

    def test_a_listing_is_presence_only_where_the_suite_has_that_role(self):
        self.assertEqual(_local.claimed(("present", "uses")), "present")
        self.assertEqual(_local.claimed(("uses",)), "uses")
        self.assertEqual(_local.claimed(("uses", "mentions")), "uses")

    def test_counts_are_small_positive_whole_numbers(self):
        self.assertEqual(_local.count("16"), 16)
        self.assertEqual(_local.count(4), 4)
        for value in ("0", "65", "-1", "1.5", "many", "", "08"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "jobs"):
                _local.count(value)

    def test_pool_keeps_order_bounds_work_and_stops_on_a_failure(self):
        active, most, lock = [0], [0], threading.Lock()
        gate = threading.Barrier(3)

        def work(item):
            with lock:
                active[0] += 1
                most[0] = max(most[0], active[0])
            if item < 3:
                gate.wait(timeout=10)
            with lock:
                active[0] -= 1
            return item * 2

        self.assertEqual(_local.pool(3, work, range(9)), [item * 2 for item in range(9)])
        self.assertEqual(most[0], 3)

        def broken(item):
            if item == 2:
                raise ValueError("scan 2 failed")
            return item

        with self.assertRaisesRegex(ValueError, "scan 2 failed"):
            _local.pool(2, broken, range(6))

    def test_identities_record_the_settings_that_can_be_chosen(self):
        with tempfile.TemporaryDirectory() as temp:
            tools = Path(temp)
            jar = tools / "cbomkit/cbomkit-action/CBOMkit-action.jar"
            jar.parent.mkdir(parents=True)
            with ZipFile(jar, "w") as archive:
                archive.writestr(
                    "META-INF/maven/org.pqca/CBOMkit-action/pom.properties", "version=v0.0.0\n"
                )
            package = tools / "cdxgen/node_modules/@cdxgen/cdxgen/package.json"
            package.parent.mkdir(parents=True)
            package.write_text('{"version": "0.0.0"}')
            metadata = tools / "semgrep-venv/lib/python3/site-packages/semgrep-0.dist-info/METADATA"
            metadata.parent.mkdir(parents=True)
            metadata.write_text("Version: 0.0.0\n")
            rules = tools / "rules"
            rules.mkdir()
            (rules / "sample.yaml").write_text("rules: []\n")
            for identity, default in (
                (cbomkit.identity, 1),
                (cdxgen.identity, 1),
                (lambda **options: semgrep.identity(rules=rules, **options), 4),
            ):
                self.assertEqual(identity(tools=tools)["settings"]["jobs"], default)
                self.assertEqual(identity(tools=tools, jobs="16")["settings"]["jobs"], 16)
                with self.assertRaisesRegex(ValueError, "jobs"):
                    identity(tools=tools, jobs="0")
            settings = cbomkit.identity(tools=tools)["settings"]
            self.assertEqual(set(settings["exclude"]), {"python", "java"})
            self.assertEqual(
                cdxgen.identity(tools=tools)["settings"]["type"],
                {"python": "python", "java": "java", "javascript": "js"},
            )

    def test_every_adapter_accepts_the_hints_it_needs(self):
        for module, needed in (
            (hoba, {"vocabulary", "roles"}),
            (hoba_screen, {"vocabulary", "roles"}),
            (semgrep, {"vocabulary", "roles"}),
            (cbomkit, {"vocabulary", "roles", "extensions"}),
            (cdxgen, {"vocabulary", "roles", "extensions"}),
            (keywords_code_only, {"vocabulary", "roles", "extensions"}),
        ):
            with self.subTest(module=module.NAME):
                self.assertLessEqual(needed, set(signature(module.adapter).parameters))
                self.assertIn("project suite", module.CLAIMS)
                self.assertIn("file suite", module.CLAIMS)


class Inventories(unittest.TestCase):
    """CycloneDX asset names, as CBOMkit and cdxgen write them."""

    NAMES = {
        "AES-128-GCM": ["aes", "gcm"],
        "AES-256": ["aes"],
        "DES-56-ECB": ["des", "ecb"],
        "3DES-CBC": ["cbc", "tdes"],
        "PBKDF2-HMAC-SHA-256": ["hmac", "pbkdf2", "sha256"],
        "RSA-PKCS1-1.5-SHA-256": ["rsa", "sha256"],
        "ECDSA-secp256r1-SHA-512": ["ec", "sha512"],
        "secp256r1": ["ec"],
        "x25519": ["x25519"],
        "Ed25519": ["ed25519"],
        "ChaCha20": ["chacha20"],
        "RC4": ["rc4"],
        "DSA-2048": ["dsa"],
        "HKDF-SHA-256": ["hkdf", "sha256"],
        "scrypt": ["scrypt"],
        "SHA3-256": ["sha3_256"],
        "BLAKE2b": ["blake2b"],
        "md5": ["md5"],
        # Outside the vocabulary, and never a shorter name by accident.
        "SHA-512/256": [],
        "SHA3-512": [],
        "Blowfish": [],
    }

    def test_asset_names_become_ids_in_every_language(self):
        for extension in (".py", ".java"):
            first, second = FILES[extension]
            for name, ids in self.NAMES.items():
                with self.subTest(extension=extension, name=name):
                    rows = kit(extension, bom(asset(name, first)))
                    self.assertEqual(rows, {first: {"present": ids}, second: {"present": []}})
        for extension in FILES:
            first, second = FILES[extension]
            for name, ids in self.NAMES.items():
                with self.subTest(tool="cdxgen", extension=extension, name=name):
                    rows = cdx(extension, bom(asset(name, second)))
                    self.assertEqual(rows, {first: {"present": []}, second: {"present": ids}})

    def test_keys_and_other_material_are_not_algorithms(self):
        first, second = FILES[".java"]
        document = bom(
            asset("secret-key@aes-256", first, kind="related-crypto-material"),
            asset("SHA-256", first, second, second),
            {"type": "library", "name": "bcprov-sha1-md5"},
        )
        self.assertEqual(
            kit(".java", document), {first: {"present": ["sha256"]}, second: {"present": ["sha256"]}}
        )

    def test_a_file_suite_still_gets_usage_claims_of_one_hash(self):
        first, second = FILES[".py"]
        document = bom(asset("SHA-256", first), asset("AES-128-GCM", second))
        hashes = ("sha256", "sha384", "sha512")
        rows = cbomkit.rows(
            document, kit_log(".py", 2, 2), FILES[".py"], "/tmp/p1", vocabulary=hashes
        )
        self.assertEqual(rows, {first: {"uses": ["sha256"]}, second: {"uses": []}})
        with self.assertRaisesRegex(ValueError, "unresolved"):
            cbomkit.rows(
                bom(asset("SHA-2", first)), kit_log(".py", 2, 1), FILES[".py"], "/tmp/p1",
                vocabulary=hashes,
            )

    def test_cbomkit_counts_one_finding_for_each_occurrence(self):
        first, second = FILES[".java"]
        document = bom(asset("SHA-256", first, second, second), asset("MD5", first))
        self.assertEqual(kit(".java", document)[second], {"present": ["sha256"]})
        for findings in (2, 3, 5):
            with self.subTest(findings=findings), self.assertRaisesRegex(ValueError, "incomplete"):
                kit(".java", document, log=kit_log(".java", 2, findings))

    def test_cbomkit_rejects_every_incomplete_signal(self):
        document = bom(asset("SHA-256", FILES[".java"][0]))
        good = kit_log(".java", 2, 1)
        self.assertEqual(kit(".java", document, log=good)[FILES[".java"][0]], {"present": ["sha256"]})
        for name, log in {
            "fewer files indexed": kit_log(".java", 1, 1),
            "fewer files parsed": kit_log(".java", 2, 1, parsed=1),
            "another language indexed": kit_log(".py", 2, 1),
            "a second module": good + "\n" + good.splitlines()[1],
            "no project scanned": good.replace("Scanned 1 java projects", "Scanned 0 java projects"),
            "a warning": good + "\n[main] WARN org.sonar.java.Frontend - Unresolved imports.",
            "an analyser error": good + "\n[main] ERROR org.sonar.java.Frontend - Unable to parse.",
            "a skipped file": good + "\n[main] INFO org.pqca - Skipped Keys.java",
            "a stack trace": good + "\njava.lang.IllegalStateException: boom",
            "no inventory line": "\n".join(good.splitlines()[:-1]),
        }.items():
            with self.subTest(signal=name), self.assertRaisesRegex(ValueError, "incomplete"):
                kit(".java", document, log=log)
        # The sentence the Java analyser prints in every run is not a skipped file.
        self.assertIn("cannot skip unchanged files", good)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            kit(".py", bom(asset("SHA-256", "app.py")), log=kit_log(".py", 3, 1))
        with self.assertRaisesRegex(ValueError, "unmapped"):
            kit(".java", bom(asset("SHA-256", "other/Main.java")))
        with self.assertRaisesRegex(ValueError, "project-level"):
            kit(".java", bom(asset("SHA-256")), log=kit_log(".java", 2, 0))

    def test_cbomkit_refuses_a_language_it_cannot_read(self):
        with self.assertRaisesRegex(ValueError, "cbomkit does not analyse javascript"):
            cbomkit.adapter(Path("raw"), tools="tools", roles=ROLES, extensions=(".js",))
        # A zero-file log from the tool is not accepted as an empty result either.
        with self.assertRaisesRegex(ValueError, "cbomkit does not analyse javascript"):
            cbomkit.rows(
                {"bomFormat": "CycloneDX"}, "Scanned 0 files with 0 lines", FILES[".js"],
                vocabulary=VOCABULARY, roles=ROLES, extensions=(".js",),
            )

    def test_cbomkit_scans_each_project_with_a_directories_only_exclusion(self):
        seen = []

        def scan(output, command, env):
            project = Path(env["GITHUB_WORKSPACE"])
            seen.append((project.name, env["CBOMKIT_EXCLUDE"]))
            (Path(env["CBOMKIT_OUTPUT_DIR"])).mkdir(parents=True)
            name = "MD5" if project.name == "p1" else "AES-128-GCM"
            document = bom(asset(name, "kq7/Main.java"))
            (Path(env["CBOMKIT_OUTPUT_DIR"]) / "cbom.json").write_text(json.dumps(document))
            return kit_log(".java", 2, 1)

        with tempfile.TemporaryDirectory() as temp, patch("scanners.cbomkit.run", scan):
            sources = Path(temp) / "sources"
            for project in ("p1", "p2"):
                for name in FILES[".java"]:
                    (sources / project / name).parent.mkdir(parents=True, exist_ok=True)
                    (sources / project / name).touch()
            adapter = cbomkit.adapter(
                Path(temp) / "raw", tools=temp, jobs="2",
                vocabulary=VOCABULARY, roles=ROLES, extensions=(".java",),
            )
            self.assertEqual(
                adapter(sources),
                {
                    "p1/kq7/Main.java": {"present": ["md5"]},
                    "p1/kq7/Keys.java": {"present": []},
                    "p2/kq7/Main.java": {"present": ["aes", "gcm"]},
                    "p2/kq7/Keys.java": {"present": []},
                },
            )
        self.assertEqual(sorted(name for name, _ in seen), ["p1", "p2"])
        (pattern,) = {pattern for _, pattern in seen}
        for path, excluded in (
            ("kq7", True), ("kq7/sub", True), ("", False),
            ("kq7/Main.java", False), ("kq7/sub/KeysTest.java", False),
        ):
            with self.subTest(path=path):
                self.assertEqual(bool(re.search(pattern, path)), excluded)

    def test_cdxgen_places_an_asset_without_a_file_on_its_project_only(self):
        first, second = FILES[".py"]
        document = bom(asset("aes"), asset("sha-256", second))
        self.assertEqual(
            cdx(".py", document),
            {first: {"present": ["aes"]}, second: {"present": ["aes", "sha256"]}},
        )
        # Scanned as a whole tree there is no project to put it in.
        with self.assertRaisesRegex(ValueError, "project-level"):
            cdx(".py", document, whole=False)
        with self.assertRaisesRegex(ValueError, "project-level"):
            cdx(".py", bom(asset("sha-256")), roles=("uses",), whole=False)

    def test_cdxgen_rejects_every_incomplete_signal(self):
        document = bom(asset("aes"))
        log = "Creating reachables slice for x\nCreating usages slice for x\nValidating BOM  valid"
        for extension in FILES:
            self.assertEqual(set(cdx(extension, bom(), log=log)), set(FILES[extension]))
            for name, options in {
                "a file without a slice": {"covered": FILES[extension][:1]},
                "a slice for another file": {"covered": FILES[extension] + ["other" + extension]},
                "no reachables pass": {"log": log.replace("Creating reachables", "No reachables")},
                "no usages pass": {"log": log.replace("Creating usages", "No usages")},
                "an invalid BOM": {"log": log.replace("  valid", "  invalid")},
                "a failure in the log": {"log": log + "\natom failed"},
            }.items():
                with self.subTest(extension=extension, signal=name), self.assertRaises(ValueError):
                    cdx(extension, document, **options)

    def test_cdxgen_runs_once_for_each_project_in_the_suite_language(self):
        for extension, kind in ((".py", "python"), (".java", "java"), (".js", "js")):
            commands = []

            def scan(output, command, env, timeout=None, kind=kind, extension=extension):
                command = list(map(str, command))
                commands.append(command)
                project = Path(command[-1])
                self.assertEqual(command[command.index("-t") + 1], kind)
                slices = {"objectSlices": [{"fileName": name} for name in FILES[extension]]}
                (output / f"{kind}-usages.slices.json").write_text(json.dumps(slices))
                (output / f"{kind}-reachables.slices.json").write_text("[]")
                Path(env["ATOM_STATUS"]).write_text("0\n" if project.name == "p3" else "0\n0\n")
                listed = [asset("PBKDF2")] if project.name == "p1" else []
                Path(command[command.index("-o") + 1]).write_text(json.dumps(bom(*listed)))
                return (
                    f"Creating reachables slice for {project}\n"
                    f"Creating usages slice for {project}\nValidating BOM  valid (js)"
                )

            with tempfile.TemporaryDirectory() as temp, patch("scanners.cdxgen.run", scan):
                (Path(temp) / "cdxgen/node_modules/@appthreat/atom-test/bin").mkdir(parents=True)
                (Path(temp) / "cdxgen/node_modules/@appthreat/atom-test/bin/atom").touch()
                sources = Path(temp) / "sources"
                for project in ("p1", "p2"):
                    for name in FILES[extension]:
                        (sources / project / name).parent.mkdir(parents=True, exist_ok=True)
                        (sources / project / name).touch()
                options = {"tools": temp, "vocabulary": VOCABULARY, "extensions": (extension,)}
                adapter = cdxgen.adapter(Path(temp) / "raw", jobs="2", roles=ROLES, **options)
                rows = adapter(sources)
                first, second = FILES[extension]
                self.assertEqual(
                    rows,
                    {
                        f"p1/{first}": {"present": ["pbkdf2"]},
                        f"p1/{second}": {"present": ["pbkdf2"]},
                        f"p2/{first}": {"present": []},
                        f"p2/{second}": {"present": []},
                    },
                )
                self.assertEqual(len(commands), 2)
                # One Atom pass that did not report success is not a completed scan.
                for name in FILES[extension]:
                    (sources / "p3" / name).parent.mkdir(parents=True, exist_ok=True)
                    (sources / "p3" / name).touch()
                again = cdxgen.adapter(Path(temp) / "again", roles=ROLES, **options)
                with self.assertRaisesRegex(ValueError, "incomplete Atom"):
                    again(sources)
                # A file suite keeps one invocation and refuses a listing without a file.
                whole = cdxgen.adapter(Path(temp) / "whole", **options)
                with self.assertRaises(ValueError):
                    whole(sources / "p1")


class Rules(unittest.TestCase):
    """Semgrep rule IDs. Invented names in the style of a ruleset's paths."""

    def test_rule_ids_become_ids_in_every_language(self):
        for extension, (first, second) in FILES.items():
            rules = [
                (first, "sample.lang.crypto.use-of-aes-ecb"),
                (first, "sample.lang.crypto.desede-is-deprecated"),
                (first, "sample.lang.crypto.weak-md5"),
                (second, "sample.lang.crypto.hardcoded-hmac-key"),
                (second, "sample.lang.crypto.insufficient-rsa-key-size"),
                (second, "sample.lang.crypto.gcm-nonce-reuse"),
                (second, "sample.lang.audit.unsafe-deserialization"),
                (second, "sample.lang.crypto.weak-hash-sha512-256"),
            ]
            with self.subTest(extension=extension):
                self.assertEqual(
                    grep(extension, rules),
                    {
                        first: {"present": ["aes", "ecb", "md5", "tdes"]},
                        second: {"present": ["gcm", "hmac", "rsa"]},
                    },
                )
                self.assertEqual(
                    grep(extension, []), {first: {"present": []}, second: {"present": []}}
                )

    def test_a_rule_naming_alternatives_stops_the_run(self):
        for rule in ("sample.md5-or-sha1", "sample.des-and-rc4", "sample.rsa-or-dsa-key"):
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, "unresolved rule ID"):
                grep(".java", [(FILES[".java"][0], rule)])
        for rule in ("", None, 7):
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, "missing rule ID"):
                grep(".js", [(FILES[".js"][0], rule)])

    def test_a_file_suite_still_reads_one_hash_token(self):
        first, second = FILES[".py"]
        rules = [(first, "sample.weak-sha256"), (second, "sample.use-of-aes-ecb")]
        result = {
            "errors": [],
            "paths": {"scanned": FILES[".py"]},
            "results": [{"path": path, "check_id": rule} for path, rule in rules],
        }
        log = "Scan completed successfully.\nRan 9 rules on 2 files: 2 findings."
        self.assertEqual(
            semgrep.rows(result, log, FILES[".py"]),
            {first: {"uses": ["sha256"]}, second: {"uses": []}},
        )

    def test_incomplete_scans_are_refused_in_every_language(self):
        for extension, (first, second) in FILES.items():
            done = "Scan completed successfully.\n"
            for name, options in {
                "a file not scanned": {"scanned": [f"/tmp/p1/{first}"]},
                "a file from elsewhere": {"scanned": [f"/tmp/p1/{first}", f"/tmp/p2/{second}"]},
                "a count of fewer files": {"log": done + "Ran 9 rules on 1 files: 0 findings."},
                "a count of other findings": {"log": done + "Ran 9 rules on 2 files: 3 findings."},
                "no completion line": {"log": "Ran 9 rules on 2 files: 0 findings."},
                "a skipped source": {
                    "log": done + f"Ran 9 rules on 2 files: 0 findings.\nskipped {second}"
                },
                "a timeout": {"log": done + "Ran 9 rules on 2 files: 0 findings.\ntimeout"},
                "an error entry": {"errors": [{"message": "parse"}]},
                "a skipped rule": {"skipped_rules": [{"rule_id": "sample.x"}]},
            }.items():
                with self.subTest(extension=extension, signal=name), self.assertRaises(ValueError):
                    grep(extension, [], **options)
            with self.assertRaisesRegex(ValueError, "unmapped"):
                grep(extension, [("other" + extension, "sample.weak-md5")])


class Hoba(unittest.TestCase):
    def test_tags_and_details_become_ids_in_every_language(self):
        cases = [
            ("md5", {}, ["md5"]),
            ("sha1", None, ["sha1"]),
            ("sha2", {"algorithm": "SHA-384"}, ["sha384"]),
            ("sha2", {"algorithm": "SHA-512/256"}, []),
            ("sha2", {}, []),
            ("sha3", {"algorithm": "SHA3-256"}, ["sha3_256"]),
            ("sha3", {"algorithm": "SHA3-512"}, []),
            ("sha3", {}, []),
            ("blake2", {"algorithm": "BLAKE2b", "parameterSet": "512"}, ["blake2b"]),
            ("blake2", {"algorithm": "BLAKE2s"}, []),
            ("hmac", {"hash": "SHA-256"}, ["hmac", "sha256"]),
            ("hmac", {}, ["hmac"]),
            ("aes", {"keySize": "256", "mode": "gcm"}, ["aes", "gcm"]),
            ("aes", {}, ["aes"]),
            ("des", {"algorithm": "DES", "mode": "ecb"}, ["des", "ecb"]),
            ("des", {"algorithm": "3DES", "mode": "cbc"}, ["cbc", "tdes"]),
            ("des", {"mode": "cbc"}, ["cbc"]),
            ("des", {}, []),
            ("rc4", {}, ["rc4"]),
            ("chacha20", {"algorithm": "ChaCha20-Poly1305"}, ["chacha20"]),
            ("ctr", {}, ["ctr"]),
            ("rsa", {"hash": "SHA-256", "padding": "pkcs1v15", "use": "sign"}, ["rsa", "sha256"]),
            ("rsa", {"keySize": "2048"}, ["rsa"]),
            ("dsa", {}, ["dsa"]),
            ("ecc", {"algorithm": "ECDSA", "hash": "SHA-512"}, ["ec", "sha512"]),
            ("ecc", {"curve": "P-256"}, ["ec"]),
            ("curve25519", {"algorithm": "Ed25519"}, ["ed25519"]),
            ("curve25519", {"algorithm": "x25519"}, ["x25519"]),
            ("curve25519", {}, []),
            ("pbkdf2", {"hash": "SHA-1"}, ["pbkdf2", "sha1"]),
            ("scrypt", {}, ["scrypt"]),
            ("hkdf", {"hash": "SHA-256"}, ["hkdf", "sha256"]),
            # Tags outside the table list nothing, whatever their detail says.
            ("tls", {"algorithm": "AES-128-GCM", "hash": "SHA-256"}, []),
            ("jwt", {"algorithm": "HS256"}, []),
            ("weak_key_size", {"algorithm": "RSA"}, []),
            ("static_iv", {"material": "salt"}, []),
            ("blowfish", {}, []),
            ("dh", {}, []),
        ]
        for extension, (first, second) in FILES.items():
            for tag, detail, ids in cases:
                with self.subTest(extension=extension, tag=tag, detail=detail):
                    self.assertEqual(
                        scanned(extension, [(second, tag, detail)]),
                        {first: {"present": []}, second: {"present": ids}},
                    )

    def test_a_detail_never_adds_an_algorithm_of_the_wrong_kind(self):
        first, _ = FILES[".py"]
        for tag, detail, ids in (
            # The member field picks inside the tag's own family only.
            ("sha2", {"algorithm": "MD5"}, []),
            ("md5", {"algorithm": "SHA-1"}, ["md5"]),
            ("des", {"algorithm": "AES"}, []),
            ("curve25519", {"algorithm": "ECDSA"}, []),
            # The hash and mode fields add hashes and modes and nothing else.
            ("hmac", {"hash": "AES"}, ["hmac"]),
            ("aes", {"mode": "RSA"}, ["aes"]),
        ):
            with self.subTest(tag=tag, detail=detail):
                self.assertEqual(scanned(".py", [(first, tag, detail)])[first], {"present": ids})
        for detail in ("SHA-256", ["SHA-256"], {"algorithm": 256}, {"hash": ["SHA-256"]}):
            with self.subTest(detail=detail), self.assertRaises(ValueError):
                scanned(".py", [(first, "sha2", detail)])

    def test_a_file_suite_keeps_usage_claims_and_stops_on_an_unresolved_family(self):
        first, second = FILES[".py"]
        occurrences = [(first, "sha2", {"algorithm": "SHA-256"}), (second, "aes", {"mode": "gcm"})]
        hashes = ("sha256", "sha384", "sha512")
        result = findings(".py", occurrences)
        self.assertEqual(
            hoba.rows(result, hashes, names=FILES[".py"], directory="/tmp/p1"),
            {first: {"uses": ["sha256"]}, second: {"uses": []}},
        )
        with self.assertRaisesRegex(ValueError, "unresolved SHA-2"):
            hoba.rows(findings(".py", [(first, "sha2", {})]), hashes, names=FILES[".py"])
        # The same finding in a project suite is left out and the scan stands.
        self.assertEqual(scanned(".py", [(first, "sha2", {})])[first], {"present": []})

    def test_incomplete_scans_are_refused_in_every_language(self):
        for extension, names in FILES.items():
            clean = findings(extension, [])
            stats = clean["stats"]
            for name, changes in {
                "a failed chunk": {"stats": {**stats, "chunks_failed": 1}},
                "a skipped file": {"stats": {**stats, "files_skipped": {"too large": 1}}},
                "a file count that differs": {"stats": {**stats, "files_scanned": 1}},
                "a missing file": {"files": clean["files"][:1], "stats": {**stats, "files_scanned": 1}},
                "a chunk error": {"chunks": [{"skipped": "", "error": "timeout"}] * 2},
                "a skipped chunk": {"chunks": [{"skipped": "binary", "error": ""}] * 2},
                "an unlisted chunk": {"chunks": clean["chunks"][:1]},
                "another tool": {"tool": "other"},
                "no occurrence list": {"occurrences": None},
            }.items():
                with self.subTest(extension=extension, signal=name), self.assertRaises(ValueError):
                    hoba.rows(
                        {**clean, **changes}, VOCABULARY, names=names, directory="/tmp/p1",
                        roles=ROLES,
                    )
            with self.assertRaisesRegex(ValueError, "unmapped"):
                scanned(extension, [("other" + extension, "md5", {})])

    def test_concurrency_is_part_of_the_command_and_the_identity(self):
        self.assertNotIn("--concurrency", hoba.command("hoba"))
        command = hoba.command("hoba", concurrency="16")
        self.assertEqual(command[command.index("--concurrency") + 1], "16")
        for value in ("0", "65", "fast"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "concurrency"):
                hoba.command("hoba", concurrency=value)
        with patch("scanners.hoba.subprocess.run") as run:
            run.return_value.stdout = "hoba-sec 0.0.0\n"
            settings = hoba.identity("hoba", concurrency="8", thorough="true")["settings"]
        self.assertIn("--concurrency 8", settings["command"])
        self.assertIn("--thorough", settings["command"])

    def test_screen_variants_become_ids_in_every_language(self):
        cases = [
            ("sha2", ["SHA-256"], ["sha256"]),
            ("sha2", ["SHA-256", "SHA-512"], ["sha256", "sha512"]),
            ("sha2", [], []),
            ("sha3", None, []),
            ("sha3", ["SHA3-256"], ["sha3_256"]),
            ("blake2", ["BLAKE2b-512"], ["blake2b"]),
            ("hmac", ["HMAC-SHA-256"], ["hmac", "sha256"]),
            ("pbkdf2", ["PBKDF2-SHA-1"], ["pbkdf2", "sha1"]),
            ("aes", ["AES-256"], ["aes"]),
            ("aes", ["AES-256-GCM"], ["aes", "gcm"]),
            ("des", ["3DES"], ["tdes"]),
            ("des", ["DES"], ["des"]),
            ("des", None, []),
            ("curve25519", ["Ed25519"], ["ed25519"]),
            ("curve25519", ["x25519"], ["x25519"]),
            ("curve25519", [], []),
            ("ecc", ["ECDSA-SHA-512"], ["ec", "sha512"]),
            ("ecc", ["EC-P-256"], ["ec"]),
            ("rsa", ["RSA-PKCS1-1.5-SHA-256"], ["rsa", "sha256"]),
            ("rsa", ["RSA-2048"], ["rsa"]),
            ("dsa", ["DSA-2048"], ["dsa"]),
            ("chacha20", ["ChaCha20-Poly1305"], ["chacha20"]),
            ("csprng", None, []),
            ("tls", ["TLS-RSA-AES-128-CBC-SHA-1"], []),
        ]
        for extension, (first, second) in FILES.items():
            for tag, variants, ids in cases:
                with self.subTest(extension=extension, tag=tag, variants=variants):
                    self.assertEqual(
                        screened(extension, [(first, tag, variants)]),
                        {first: {"present": ids}, second: {"present": []}},
                    )
            for files in (1, 3, None):
                if files is None:
                    self.assertEqual(set(screened(extension, [])), {first, second})
                    continue
                with self.subTest(extension=extension, files=files):
                    with self.assertRaisesRegex(ValueError, "incomplete Hoba screen"):
                        screened(extension, [], files=files)
            with self.assertRaisesRegex(ValueError, "unexpected file"):
                screened(extension, [("other" + extension, "md5", None)])
        hashes = ("sha256", "sha384", "sha512")
        first, second = FILES[".py"]
        result = {"tool": "hoba-sec", "files": 2, "signs": [
            {"file": first, "tag": "sha2", "variants": ["SHA-256"]},
            {"file": second, "tag": "hmac", "variants": ["HMAC-SHA-384"]},
        ]}
        self.assertEqual(
            hoba_screen.rows(result, FILES[".py"], hashes),
            {first: {"uses": ["sha256"]}, second: {"uses": []}},
        )


class CodeOnly(unittest.TestCase):
    SOURCE = (
        "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
        "import hashlib\n"
        "# md5 and rc4 are gone\n"
        'NOTE = "we used des once"\n'
        "def main():\n"
        '    hashlib.new("sha1")\n'
        "    return hashlib.sha256(b'x'), Ed25519PrivateKey, algorithms.TripleDES\n"
    )

    def test_identifiers_are_presence_claims_and_text_is_not(self):
        with tempfile.TemporaryDirectory() as temp:
            sources = Path(temp)
            (sources / "p1/core").mkdir(parents=True)
            (sources / "p1/app.py").write_text(self.SOURCE)
            (sources / "p1/core/plain.py").write_text("def helper(value):\n    return value\n")
            adapter = keywords_code_only.adapter(
                sources, vocabulary=VOCABULARY, roles=ROLES, extensions=(".py",)
            )
            self.assertEqual(
                adapter(sources),
                {
                    "p1/app.py": {"present": ["ed25519", "hmac", "pbkdf2", "sha256", "tdes"]},
                    "p1/core/plain.py": {"present": []},
                },
            )
            usage = keywords_code_only.adapter(sources)
            self.assertEqual(usage(sources)["p1/app.py"], {"uses": ["sha256"]})

    def test_other_languages_are_refused(self):
        for extension, name in ((".java", "java"), (".js", "javascript")):
            with self.subTest(extension=extension):
                with self.assertRaisesRegex(ValueError, f"does not analyse {name}"):
                    keywords_code_only.adapter(
                        Path("raw"), vocabulary=VOCABULARY, roles=ROLES, extensions=(extension,)
                    )


if __name__ == "__main__":
    unittest.main()
