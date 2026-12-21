"""A results site over small campaigns: its pages, its front page and its plan."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cbom_bench import campaign, league, site
from cbom_bench.suites import pyapps, pyrepo

KEYWORDS = {"name": "keywords", "label": 'Keys <tag> & "words"', "adapter": "cbom_bench.baseline"}
CODE = {"name": "code", "label": "Identifiers", "adapter": "scanners.keywords_code_only"}


def quiet(line):
    pass


class Site(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name)
        for name, suite, scanners in (
            ("apps-42", {"id": pyapps.ID, "seed": 42, "limit": 8}, [KEYWORDS, CODE]),
            ("apps-43", {"id": pyapps.ID, "seed": 43, "limit": 8}, [KEYWORDS]),
            ("repo-42", {"id": pyrepo.ID, "seed": 42, "limit": 4}, [KEYWORDS]),
        ):
            campaign.init(cls.base / name, {"repeats": 1, "suites": [suite], "scanners": scanners})
            campaign.run(cls.base / name, stream=quiet)
        cls.plan = {
            "repository": "https://example.org/cbom-bench",
            "updated": "1 January 2027",
            "pages": [
                {"name": "applications", "title": "Small <applications>", "about": "Two seeds & one scanner on both.",
                 "campaigns": ["apps-42", "apps-43"]},
                {"name": "repositories", "title": "Repositories", "campaigns": ["repo-42"]},
            ],
        }

    def test_the_site_holds_a_front_page_and_one_page_per_entry(self):
        with tempfile.TemporaryDirectory() as out:
            written = site.build(Path(out) / "site", self.plan, self.base)
            self.assertEqual([path.name for path in written], ["applications.html", "repositories.html", "index.html"])
            self.assertEqual(sorted(path.name for path in (Path(out) / "site").iterdir()),
                             [".nojekyll", "applications.html", "index.html", "repositories.html"])
            front = (Path(out) / "site" / "index.html").read_text()
            both = campaign.combine([campaign.summarize(self.base / "apps-42"), campaign.summarize(self.base / "apps-43")])
            # A page is the comparison of the same campaigns, with the name in the top bar opening the front page.
            page = (Path(out) / "site" / "applications.html").read_text()
            self.assertEqual(page, league.page(both, home="index.html"))
            self.assertIn('<a class="brand" href="index.html">CBOM Bench</a>', page)
            self.assertNotIn("<a ", league.page(both))
            # Building again replaces the pages.
            (Path(out) / "site" / "index.html").write_text("stale")
            (Path(out) / "site" / "applications.html").write_text("stale")
            self.assertEqual(len(site.build(Path(out) / "site", self.plan, self.base)), 3)
            self.assertEqual((Path(out) / "site" / "index.html").read_text(), front)
            self.assertEqual((Path(out) / "site" / "applications.html").read_text(), page)
        # The plan's words are escaped, and each card links to its page.
        self.assertIn('<h2><a href="applications.html">Small &lt;applications&gt;</a></h2>', front)
        self.assertIn("Two seeds &amp; one scanner on both.", front)
        self.assertIn('<a href="https://example.org/cbom-bench">', front)
        self.assertIn("Updated 1 January 2027.", front)
        self.assertEqual(front.count("Open the full comparison"), 2)
        # The line above each picture is the one on the page it leads to.
        self.assertIn(" · ".join(league.facts(both)), front)
        self.assertIn(" · ".join(league.facts(both)), page)
        self.assertIn("16 applications · 2 seeds, each a new draw of every suite · 2 scanners · 3 scored runs", front)

    def test_the_picture_shows_measured_numbers_only(self):
        both = campaign.combine([campaign.summarize(self.base / "apps-42"), campaign.summarize(self.base / "apps-43")])
        role = site.leading_role(both["cells"].values())
        self.assertEqual(role, "present")
        html = site.headline(both)
        for row in league.overall(both, role):
            self.assertIn(league.percent(row["value"]), html)
        # The scanner that saw one of two seeds says so.
        self.assertIn("Identifiers<small>1 of 2 seeds</small>", html)
        self.assertIn("Keys &lt;tag&gt; &amp; &quot;words&quot;", html)
        # Repositories are drawn by size, with the two measures that the front page keeps.
        repo = campaign.summarize(self.base / "repo-42")
        html = site.headline(repo)
        self.assertIn("Precision", html)
        self.assertIn("Repositories entirely right", html)
        self.assertNotIn("Recall", html)
        self.assertNotIn("False claims", html)
        self.assertIn("10 files", html)
        suite = repo["suites"][pyrepo.ID]
        cells = [cell for cell in repo["cells"].values() if cell["runs"]]
        self.assertEqual(html.count("<table"), 2)
        self.assertIn(league.role_charts(suite, cells, "present", site.HEADLINES), html)
        # Every measure of the role is still on the full page.
        self.assertEqual(league.role_charts(suite, cells, "present").count("<table"), 4)

    def test_the_picture_takes_its_role_from_the_scanners_it_shows(self):
        ran = [{}]
        self.assertEqual(site.leading_role([{"scanner": "a", "runs": ran, "roles": ["uses"]}]), "uses")
        self.assertEqual(site.leading_role([{"scanner": "a", "runs": ran, "roles": ["present", "uses"]}]), "present")
        # A scanner without a completed run has no say.
        self.assertEqual(site.leading_role([{"scanner": "a", "runs": ran, "roles": ["uses"]},
                                            {"scanner": "b", "runs": [], "roles": ["present"]},
                                            {"scanner": "c", "runs": [], "roles": ["present"]}]), "uses")
        # Two application scanners that claim only usage do not empty the repository picture.
        repo = campaign.summarize(self.base / "repo-42")
        mixed = copy.deepcopy(repo)
        mixed["suites"]["other-apps"] = {"cases": 1, "seed": 42}
        for name in ("a", "b"):
            mixed["cells"][f"other-apps/{name}"] = {"scanner": name, "suite": "other-apps", "runs": ran, "roles": ["uses"]}
        self.assertEqual(site.headline(mixed), site.headline(repo))
        self.assertIn('<i class="fill"', site.headline(repo))

    def test_seeds_are_counted_for_each_suite(self):
        def cell(suite, *seeds):
            runs = [{"seed": seed, "roles": {"present": {"exact_files": 5}}} for seed in seeds]
            return {"scanner": "one", "label": "One", "suite": suite, "runs": runs, "roles": ["present"], "completed": len(runs)}

        def summary(first, second):
            return {"scanners": ["one"], "cells": {"a/one": cell("a", *first), "b/one": cell("b", *second)},
                    "suites": {"a": {"cases": 10, "seed": 42, "seeds": [42, 43]}, "b": {"cases": 10, "seed": 42, "seeds": [42, 43]}}}

        self.assertEqual(league.overall(summary((42, 43), (42, 43)), "present")[0]["gaps"], "")
        self.assertEqual(league.overall(summary((42,), (42,)), "present")[0]["gaps"], "1 of 2 seeds")
        # Both seeds were seen somewhere, and one suite still lacks one.
        self.assertEqual(league.overall(summary((42, 43), (42,)), "present")[0]["gaps"], "fewer seeds on some suites")
        self.assertIn("2 seeds, each a new draw of every suite", league.facts(summary((42, 43), (42, 43))))
        # Two suites at different seeds are two seeds, and neither is a draw of every suite.
        apart = summary((42,), (43,))
        apart["suites"]["a"]["seeds"], apart["suites"]["b"].update(seed=43, seeds=[43])
        apart["suites"]["a"]["seeds"] = [42]
        self.assertIn("2 seeds", league.facts(apart))
        self.assertNotIn("2 seeds, each a new draw of every suite", league.facts(apart))

    def test_a_scanner_with_fewer_seeds_says_so_in_a_size_chart(self):
        repo = campaign.summarize(self.base / "repo-42")
        suite = repo["suites"][pyrepo.ID]
        cells = [cell for cell in repo["cells"].values() if cell["runs"]]
        self.assertNotIn("seeds</small>", league.role_charts(suite, cells, "present"))
        self.assertIn("<small>1 of 2 seeds</small>", league.role_charts(dict(suite, seeds=[42, 43]), cells, "present"))

    def test_a_wrong_plan_is_refused(self):
        page = self.plan["pages"][0]
        for wrong, message in (
            ({}, "list of pages"),
            ({"pages": []}, "list of pages"),
            ({"pages": [page], "repository": "javascript:alert(1)"}, "https address"),
            ({"pages": [page], "repository": "https://"}, "https address"),
            ({"pages": [page], "repository": "http://example.org/x"}, "https address"),
            ({"pages": [page], "repository": 7}, "https address"),
            ({"pages": [page], "updated": 20261221}, "updated must be text"),
            ({"pages": [dict(page, name="index")]}, "its own name"),
            ({"pages": [dict(page, name="../up")]}, "its own name"),
            ({"pages": [dict(page, name="Apps")]}, "its own name"),
            ({"pages": [page, page]}, "its own name"),
            ({"pages": [dict(page, title=" ")]}, "needs a title"),
            ({"pages": [dict(page, about=3)]}, "about must be text"),
            ({"pages": [dict(page, campaigns=[])]}, "campaign directories"),
            ({"pages": [dict(page, campaigns="apps-42")]}, "campaign directories"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                site.check(wrong)
        with tempfile.TemporaryDirectory() as out:
            # A campaign that is not there fails before anything is written.
            broken = {"pages": [dict(page, campaigns=["missing"])]}
            with self.assertRaises((OSError, ValueError)):
                site.build(Path(out) / "site", broken, self.base)
            self.assertFalse((Path(out) / "site").exists())

    def test_the_command_writes_the_site(self):
        with tempfile.TemporaryDirectory() as out:
            plan = Path(out) / "site.json"
            pages = [dict(page, campaigns=[str(self.base / path) for path in page["campaigns"]]) for page in self.plan["pages"]]
            plan.write_text(json.dumps(dict(self.plan, pages=pages)))
            command = [sys.executable, "-m", "cbom_bench", "campaign", "site", str(Path(out) / "site")]
            done = subprocess.run([*command, "--plan", str(plan)], capture_output=True, text=True, check=True)
            self.assertEqual(done.stdout.splitlines()[-1], str(Path(out) / "site" / "index.html"))
            self.assertIn("How well do scanners find", (Path(out) / "site" / "index.html").read_text())
            missing = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertIn("site needs --plan", missing.stderr)


if __name__ == "__main__":
    unittest.main()
