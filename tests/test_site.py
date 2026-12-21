"""A results site over small campaigns: its pages, its front page and its plan."""

import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbom_bench import campaign, league, site
from cbom_bench.baseline import keywords
from cbom_bench.generate import generate
from cbom_bench.score import score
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
            # The site adds its navigation without changing the standalone comparison.
            page = (Path(out) / "site" / "applications.html").read_text()
            self.assertEqual(page, league.page(both, plan=self.plan, entry=self.plan["pages"][0]))
            self.assertIn('<a class="brand" href="index.html">CBOM Bench</a>', page)
            self.assertIn("<title>Small &lt;applications&gt; · CBOM Bench</title>", page)
            self.assertIn("<h1>Small &lt;applications&gt;</h1>", page)
            self.assertNotIn("cases.html", page)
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
        self.assertEqual(front.count(">Open the full comparison</a>"), 2)
        self.assertIn('aria-label="Open the full comparison for Small &lt;applications&gt;"', front)
        # The line above each picture is the one on the page it leads to.
        self.assertIn(" · ".join(league.facts(both)), front)
        self.assertIn(" · ".join(league.facts(both)), page)
        self.assertIn("16 applications · 2 seeds, each a new draw of every suite · 2 scanners · 3 scored runs", front)

    def test_casebook_is_built_only_when_requested(self):
        with tempfile.TemporaryDirectory() as out, patch("cbom_bench.casebook.catalog") as catalog:
            directory = Path(out) / "site"
            site.build(directory, self.plan, self.base)
            catalog.assert_not_called()
            self.assertNotIn("cases.html", (directory / "index.html").read_text())
            plan = dict(self.plan, casebook=True)
            catalog.side_effect = ValueError("verification failed")
            with self.assertRaisesRegex(ValueError, "verification failed"):
                site.build(directory, plan, self.base)
            self.assertFalse((directory / "cases.html").exists())
            catalog.side_effect = None
            entry = {"id": "python-hash-v1", "seed": 42, "count": 1, "scanners": ["A"], "file": "cases/a.js", "version": "0"}
            catalog.return_value = [(entry, "test")]
            paths = site.build(directory, plan, self.base)
            self.assertIn(directory / "cases.html", paths)
            self.assertEqual((directory / "cases" / "a.js").read_text(), "test")
            self.assertIn('href="cases.html"', (directory / "index.html").read_text())
            self.assertIn('"id": "python-hash-v1"', (directory / "cases.html").read_text())

    def test_pages_link_to_each_other_and_to_existing_sections(self):
        with tempfile.TemporaryDirectory() as out, patch("cbom_bench.casebook.catalog", return_value=[]):
            directory = Path(out) / "site"
            plan = dict(self.plan, casebook=True)
            pages = site.build(directory, plan, self.base)
            for page in pages:
                html = page.read_text()
                nav = html.split("<nav ", 1)[1].split("</nav>", 1)[0]
                self.assertEqual(nav.count('aria-current="page"'), 1)
                self.assertIn(f'href="{page.name}" aria-current="page"', nav)
                for target in pages:
                    self.assertIn(f'href="{target.name}"', nav)
                ids = re.findall(r'\bid="([^"]+)"', html)
                self.assertEqual(len(ids), len(set(ids)))
                for target in re.findall(r'href="#([^"]+)"', html):
                    self.assertIn(target, ids)
                self.assertIn('href="#top"', html)
            apps_page = (directory / "applications.html").read_text()
            self.assertIn(f'href="#{pyapps.ID}"', apps_page)
            self.assertIn(f'href="cases.html#{pyapps.ID}"', apps_page)
            repo = (directory / "repositories.html").read_text()
            self.assertIn('href="#components"', repo)
            self.assertIn('href="#present"', repo)
            self.assertNotIn('href="#uses"', repo)
            self.assertIn(f'href="cases.html#{pyrepo.ID}"', repo)

    def test_walkthrough_matches_both_demo_files(self):
        front = site.front({"pages": []}, [])
        self.assertIn('id="method"', front)
        self.assertIn('type="checkbox" checked', front)
        self.assertIn("python-hash-v1 · seed 42", front)
        example = front.split("<pre>")[1].split("</pre>")[0]
        mixed = re.sub("<[^>]+>", "", example) + "\n"
        direct = mixed.split("#")[0]
        with tempfile.TemporaryDirectory() as out:
            root = Path(out) / "demo"
            generate(root, 42)
            sources = root / "sources"
            files = {path.read_text(): path.name for path in sources.iterdir()}
            claims = keywords(sources)
            errors = {row["path"]: row for row in score(root, claims)["failures"]}
        self.assertEqual(claims[files[direct]]["uses"], ["sha256"])
        self.assertNotIn(files[direct], errors)
        self.assertEqual(claims[files[mixed]]["uses"], ["sha256", "sha512"])
        self.assertEqual(errors[files[mixed]]["extra"], ["sha512"])
        self.assertEqual(errors[files[mixed]]["missing"], [])
        self.assertIn("SHA-256 found", front)
        self.assertIn("SHA-512 extra", front)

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

    def test_bars_run_from_best_to_worst_and_partial_scanners_stand_apart(self):
        def row(label, value, whole=True):
            return {"label": label, "value": value, "whole": whole, "gaps": ""}

        html = league.overall_bars([row("Low", 0.2), row("Part", 1.0, False), row("High", 0.9), row("Silent", None)])
        places = [html.index(f">{name}<") for name in ("High", "Low", "Part")]
        self.assertEqual(places, sorted(places))
        self.assertLess(html.index(">Low<"), html.index("not directly comparable"))
        self.assertLess(html.index("not directly comparable"), html.index(">Part<"))
        self.assertNotIn("Silent", html)
        self.assertNotIn("not directly comparable", league.overall_bars([row("Low", 0.2)]))

    def test_a_repository_page_opens_with_what_was_measured(self):
        def summary(*rows):
            cells = {name: {"suite": "r", "scanner": name, "label": name, "roles": ["present"], "runs": [
                {"seed": 42, "roles": {"present": {"groups": {"1000 files": {"projects_exact": right, "projects": 24}}}}}]}
                for name, right in rows}
            return {"cells": cells, "suites": {"r": {"groups": ["1000 files"], "projects": {"1000 files": 24}}}}

        said = league.repository_verdict
        self.assertEqual(said(summary(("Keys", 0), ("Model, slice", 24))),
                         "At 1,000 files, Model (slice) gets 24 of 24 repositories entirely right. Keys gets none.")
        self.assertEqual(said(summary(("A", 0), ("B", 24), ("C", 0))),
                         "At 1,000 files, B gets 24 of 24 repositories entirely right. No other scanner gets one.")
        self.assertEqual(said(summary(("A", 20), ("B", 24), ("C", 24))),
                         "At 1,000 files, B and C get 24 of 24 repositories entirely right. A is next with 20.")
        self.assertEqual(said(summary(("A", 0))), "At 1,000 files, no scanner gets a repository entirely right.")

    def test_every_cell_names_its_column_for_a_phone(self):
        for paths, entry in ((["apps-42", "apps-43"], 0), (["repo-42"], 1)):
            html = league.page(site.summary_of(paths, self.base), plan=self.plan, entry=self.plan["pages"][entry])
            for body in re.findall(r'<table class="grid.*?<tbody>(.*?)</tbody>', html, re.S):
                self.assertEqual(body.count("<td"), body.count("data-label=") + body.count("<td></td>"))
        # A standalone report keeps its table as it was.
        self.assertNotIn("data-label", league.page(campaign.summarize(self.base / "apps-42")))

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
