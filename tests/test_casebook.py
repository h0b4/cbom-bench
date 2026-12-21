"""The public tour follows the verified cases and the real baseline."""

import base64
import gzip
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench import ROLES, SUITES, USAGE, casebook, site
from cbom_bench.suites import crossfile, libraries, load, pyapps, pyrepo, semantics


class Casebook(unittest.TestCase):
    def test_every_suite_has_a_chapter(self):
        self.assertEqual(set(casebook.TOUR), set(SUITES))

    def test_every_role_has_a_label(self):
        template = Path(casebook.__file__).with_name("casebook.html").read_text()
        labels = set(re.findall(r"(\w+):'", re.search(r"const roles=\{(.*?)\}", template)[1]))

        def roles(suite):
            package = load(suite)
            return package.ROLES if package else casebook.example(suite)["roles"]

        self.assertEqual({role for suite in SUITES for role in roles(suite)} - labels, set())

    def test_hash_cases_keep_unclaimed_roles_out_of_the_score(self):
        for suite, count, failures in (
            (USAGE, 24, 12), (ROLES, 9, 9), (semantics.ID, 30, 21),
            (crossfile.ID, 42, 39), (libraries.ID, 25, 12),
        ):
            with self.subTest(suite=suite):
                rows = casebook.example(suite)["cases"]
                self.assertEqual(len(rows), count)
                self.assertEqual(sum(bool(row["errors"]) for row in rows), failures)
                if suite == ROLES:
                    for row in rows:
                        self.assertEqual(row["claims"]["mentions"], [])
                        self.assertEqual(row["errors"]["mentions"]["missing"], row["verified"]["mentions"])
                if suite == crossfile.ID:
                    caller = next(row for row in rows if row["form"] == "swapped_provider")
                    self.assertIn("provides", caller["verified"])
                    self.assertNotIn("provides", caller["claims"])
                    self.assertEqual(caller["errors"], {"uses": {"missing": caller["verified"]["uses"]}})

    def test_cases_stay_distinct_and_twin_edits_exclude_unchanged_lines(self):
        for suite in (pyapps.ID, pyrepo.ID):
            chapter = casebook.example(suite, limit=2)
            rows = chapter["cases"]
            self.assertEqual({row["index"] for row in rows}, {0, 1})
            self.assertEqual(len(chapter["twins"]), 1)
            self.assertTrue(chapter["twins"][0]["changes"])
            self.assertEqual(chapter["twins"][0]["exact"], not any(row["errors"] for row in rows))
            for row in rows:
                self.assertEqual(list(row["claims"]), ["present"])
                self.assertIn("uses", row["unknown"])
            if suite == pyrepo.ID:
                self.assertEqual(sum(len(row["source"]) for row in rows), 20)
                self.assertEqual({row["ladder"] for row in rows}, {0})
        rows = [
            {"index": i, "path": name, "source": {name + "/Main.java": f"package {name};\n{value}\nkeep\n{value}"}}
            for i, (name, value) in enumerate((("p111", "x"), ("p222", "y")))
        ]
        pair = {"name": "retarget", "correct": {"present": False}}
        self.assertEqual(next(casebook.twins(rows, [pair]))["changes"],
                         {"<project>/Main.java": [[["x"], ["y"]], [["x"], ["y"]]]})

    def test_failed_and_incomplete_scans_stop_the_build(self):
        for bad in (OSError("scan failed"), None):
            with patch.object(casebook.baseline, "keywords", side_effect=bad, return_value={}):
                with self.assertRaises((ValueError, OSError)):
                    casebook.example(USAGE)

    def test_optional_page_is_self_contained(self):
        chapter = casebook.example(USAGE)
        entry = {"id": USAGE, "intro": casebook.TOUR[USAGE], "count": 24, "data": casebook.pack(chapter)}
        unpacked = json.loads(gzip.decompress(base64.b64decode(entry["data"])))
        self.assertEqual(unpacked["cases"], chapter["cases"])
        plan = {"casebook": True, "pages": [{"name": "apps", "title": "Apps", "campaigns": ["demo"]}]}
        html = casebook.page([entry])
        self.assertIn(entry["data"], html)
        self.assertNotIn("<script src", html)
        self.assertNotIn("__DATA__", html)
        with self.assertRaisesRegex(ValueError, "casebook"):
            site.check(dict(plan, casebook="yes"))
        with self.assertRaisesRegex(ValueError, "own name"):
            site.check(dict(plan, pages=[dict(plan["pages"][0], name="cases")]))
