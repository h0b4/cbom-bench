"""The explorer shows what each scanner claimed about every verified case."""

import base64
import gzip
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench import ROLES, SUITES, USAGE, campaign, casebook, site
from cbom_bench.generate import generate
from cbom_bench.score import measure
from cbom_bench.suites import crossfile, libraries, load, pyapps, pyrepo, semantics
from cbom_bench.workflow import execute, load_adapter


class Casebook(unittest.TestCase):
    def test_every_suite_has_a_chapter(self):
        self.assertEqual(set(casebook.TOUR), set(SUITES))

    def test_every_role_has_a_label(self):
        template = Path(casebook.__file__).with_name("casebook.html").read_text()
        labels = set(re.findall(r"(\w+):'", re.search(r"const roles=\{(.*?)\}", template)[1]))

        def roles(suite):
            package = load(suite)
            return package.ROLES if package else casebook.fresh(suite)["roles"]

        self.assertEqual({role for suite in SUITES for role in roles(suite)} - labels, set())

    def test_hash_cases_keep_unclaimed_roles_out_of_the_score(self):
        for suite, count, failures in (
            (USAGE, 24, 12), (ROLES, 9, 9), (semantics.ID, 30, 21),
            (crossfile.ID, 42, 39), (libraries.ID, 25, 12),
        ):
            with self.subTest(suite=suite):
                book = casebook.fresh(suite)
                rows = book["cases"]
                self.assertEqual(len(rows), count)
                self.assertEqual([scanner["label"] for scanner in book["scanners"]], ["Keyword baseline"])
                wrong = [row for row in rows if any(exact == 0 for exact, _ in row["claims"][0].values())]
                self.assertEqual(len(wrong), failures)
                if suite == ROLES:
                    self.assertEqual({row["claims"][0]["mentions"][0] for row in rows}, {0})
                    self.assertEqual([dict(row["claims"][0]["mentions"][1]) for row in rows], [{}] * 9)
                if suite == crossfile.ID:
                    caller = next(row for row in rows if row["form"] == "swapped_provider")
                    self.assertIn("provides", caller["verified"])
                    self.assertEqual(book["scanners"][0]["roles"], ["uses"])
                    self.assertEqual(caller["claims"], [{"uses": [0, {}]}])

    def test_cases_stay_distinct_and_twin_edits_exclude_unchanged_lines(self):
        for suite in (pyapps.ID, pyrepo.ID):
            book = casebook.fresh(suite, limit=2)
            rows = book["cases"]
            self.assertEqual({row["index"] for row in rows}, {0, 1})
            self.assertEqual(len(book["twins"]), 1)
            self.assertTrue(book["twins"][0]["changes"])
            for row in rows:
                self.assertEqual([list(claims) for claims in row["claims"]], [["present"]])
                self.assertIn("uses", row["unknown"])
            if suite == pyrepo.ID:
                self.assertEqual(sum(len(row["source"]) for row in rows), 20)
                self.assertEqual({row["ladder"] for row in rows}, {0})
        rows = [
            {"index": i, "path": name, "source": {name + "/Main.java": f"package {name};\n{value}\nkeep\n{value}"}}
            for i, (name, value) in enumerate((("p111", "x"), ("p222", "y")))
        ]
        self.assertEqual(next(casebook.twins(rows, [{"name": "retarget"}]))["changes"],
                         {"<project>/Main.java": [[["x"], ["y"]], [["x"], ["y"]]]})

    def test_failed_and_incomplete_scans_stop_the_build(self):
        for bad in (OSError("scan failed"), None):
            with patch.object(casebook.baseline, "keywords", side_effect=bad, return_value={}):
                with self.assertRaises((ValueError, OSError)):
                    casebook.fresh(USAGE)

    def test_a_claim_is_counted_over_runs_and_an_unknown_one_costs_nothing(self):
        case = {"sha256": "0", "files": {}, "form": "plain", "group": "g", "index": 0, "pair": 0, "traits": {},
                "present": ["md5"], "uses": [], "unknown": {"present": ["aes"], "uses": []}}
        manifest = {"suite": pyapps.ID, "cases": {"p": case}}

        def run(*present):
            claims = {"suite": pyapps.ID, "roles": ["present"], "files": {"p": {"sha256": "0", "present": list(present)}}}
            return claims, {"roles": {"present": measure(manifest["cases"], claims["files"], "present", pyapps.ID, ("md5", "sha1", "aes"))}}

        roles, result = casebook.tally(manifest, [run("md5"), run("md5", "aes"), run("md5", "sha1"), run()])
        self.assertEqual(roles, ["present"])
        self.assertEqual(result, {"p": {"present": [2, {"md5": 3, "aes": 1, "sha1": 1}]}})

    def test_each_text_is_kept_once(self):
        book = {"cases": [{"source": {"a": "same", "b": "other"}}, {"source": {"c": "same"}}]}
        packed = json.loads(gzip.decompress(base64.b64decode(casebook.pack(book))))
        self.assertEqual(packed, {"cases": [{"source": {"a": 0, "b": 1}}, {"source": {"c": 0}}], "texts": ["same", "other"]})
        self.assertEqual(book["cases"][1]["source"], {"c": "same"})

    def test_saved_attempts_join_a_suite_without_a_campaign(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "suite"
            generate(root, casebook.SEED, USAGE)
            for repeat in (1, 2):
                execute(root, USAGE, load_adapter("scanners.keywords_code_only"), {},
                        Path(temp) / "code" / f"repeat-{repeat:02d}", "Code", repeat, 2)
            book = casebook.fresh(USAGE, [("Code", Path(temp) / "code")])
            self.assertEqual([(s["label"], s["runs"], s["cases"]) for s in book["scanners"]],
                             [("Keyword baseline", 1, 24), ("Code", 2, 24)])
            self.assertEqual(sum(row["claims"][1]["uses"][0] for row in book["cases"]), 42)
            # A damaged attempt is a scan without a result, never an empty answer.
            for repeat in (1, 2):
                (Path(temp) / "code" / f"repeat-{repeat:02d}" / "claims.json").write_text("{}")
            book = casebook.fresh(USAGE, [("Code", Path(temp) / "code")])
            self.assertEqual((len(book["scanners"]), book["failed"]), (1, ["Code"]))
            with self.assertRaisesRegex(ValueError, "no attempt"):
                casebook.fresh(USAGE, [("Code", Path(temp) / "nothing")])

    def test_page_names_its_books_and_the_plan_is_checked(self):
        plan = {"casebook": True, "pages": [{"name": "apps", "title": "Apps", "campaigns": ["demo"]}]}
        entry = {"id": USAGE, "seed": 42, "count": 24, "scanners": ["A"], "file": "cases/x.js", "version": "0"}
        html = casebook.page([entry, dict(entry, seed=43)])
        self.assertEqual(json.loads(re.search(r"const data=(.*);\n", html)[1])["suites"][0]["books"],
                         [entry, dict(entry, seed=43)])
        self.assertNotIn("__DATA__", html)
        for wrong in ("yes", {"runs": []}, {"attempts": {"A": "runs/a"}}, {"labels": {"runs/a": "A"}}):
            with self.assertRaisesRegex(ValueError, "casebook"):
                site.check(dict(plan, casebook=wrong))
        site.check(dict(plan, casebook={"attempts": {"A": ["runs/a"]}, "labels": {"demo": {"a": "A"}}}))
        with self.assertRaisesRegex(ValueError, "own name"):
            site.check(dict(plan, pages=[dict(plan["pages"][0], name="cases")]))


class Shelf(unittest.TestCase):
    """The explorer over real campaigns: what every scanner said, at the seeds that add one."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name)
        words = {"name": "words", "label": "Words", "adapter": "cbom_bench.baseline"}
        code = {"name": "code", "label": "Code", "adapter": "scanners.keywords_code_only"}
        for name, seed, limit, repeats, scanners in (
            ("main", 42, 8, 2, [words]), ("part", 42, 4, 1, [code]), ("other", 43, 8, 1, [words]), ("more", 44, 8, 1, [words, code | {"label": "Late"}]),
        ):
            campaign.init(cls.base / name, {"repeats": repeats, "suites": [{"id": pyapps.ID, "seed": seed, "limit": limit}],
                                            "scanners": scanners})
            campaign.run(cls.base / name, stream=lambda line: None)

    def plan(self, *campaigns, **options):
        return {"pages": [{"name": "a", "title": "A", "campaigns": list(campaigns)}], "casebook": options or True}

    def books(self, *campaigns, **options):
        with patch.object(casebook, "TOUR", {pyapps.ID: casebook.TOUR[pyapps.ID]}):
            return list(casebook.shelf(self.plan(*campaigns, **options), self.base))

    def test_scanners_of_several_campaigns_meet_on_the_same_cases(self):
        [(suite, seed, book)] = self.books("part", "main", "main")
        self.assertEqual((suite, seed, len(book["cases"])), (pyapps.ID, 42, 8))
        self.assertEqual([(s["label"], s["runs"], s["cases"]) for s in book["scanners"]], [("Words", 2, 8), ("Code", 1, 4)])
        # A case that a scanner never saw is not an empty answer.
        self.assertEqual([row["claims"][1] is None for row in book["cases"]], [False] * 4 + [True] * 4)
        summary = campaign.summarize(self.base / "main")
        [cell] = summary["cells"].values()
        exact = sum(row["claims"][0]["present"][0] for row in book["cases"])
        self.assertEqual(exact, sum(run["roles"]["present"]["exact_files"] for run in cell["runs"]))

    def test_a_later_seed_is_shown_when_it_adds_a_scanner(self):
        self.assertEqual([seed for _, seed, _ in self.books("main", "other", "more")], [42, 44])

    def test_two_scanners_need_two_names(self):
        with self.assertRaisesRegex(ValueError, "Rename one"):
            self.books("main", "part", labels={"part": {"code": "Words"}})
        [(_, _, book)] = self.books("main", "part", labels={"part": {"code": "Renamed"}})
        self.assertEqual([s["label"] for s in book["scanners"]], ["Words", "Renamed"])

    def test_a_score_that_does_not_follow_from_the_claims_stops_the_build(self):
        with patch.object(casebook, "exact_counts", side_effect=[{"present": 1}, {"present": 2}]):
            with self.assertRaisesRegex(ValueError, "does not follow"):
                self.books("main")

    def test_the_site_writes_one_script_for_each_book_and_clears_old_ones(self):
        with patch.object(casebook, "TOUR", {pyapps.ID: casebook.TOUR[pyapps.ID]}):
            out = self.base / "site"
            (out / "cases").mkdir(parents=True)
            (out / "cases" / "old.js").write_text("stale")
            site.build(out, self.plan("main", "more"), self.base)
        names = [f"{pyapps.ID}-42.js", f"{pyapps.ID}-44.js"]
        self.assertEqual(sorted(path.name for path in (out / "cases").iterdir()), names)
        script = (out / "cases" / names[0]).read_text()
        self.assertTrue(script.startswith(f'openBook("{pyapps.ID}@42","'))
        self.assertIn(f'"file": "cases/{names[0]}"', (out / "cases.html").read_text())
