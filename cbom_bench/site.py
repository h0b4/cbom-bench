"""A results site: one comparison page per group of campaigns and a front page.

A site plan names the pages and the campaigns behind each:

    {"repository": "https://example.org/cbom-bench",
     "updated": "21 December 2026",
     "pages": [{"name": "applications", "title": "Small applications",
                "about": "One sentence on what was run.",
                "campaigns": ["runs/campaign", "runs/seed-43"]}]}

A page is the comparison of ``campaign report`` over its campaigns. The front
page gives every page one picture and a link to the rest. Titles, the two
sentences and the date are the plan's words. Every number is measured: it
comes from ``campaign.summarize``, as on the pages themselves.
"""

import re
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from . import apps, campaign, league

NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
HEADLINES = ("Precision", "Repositories entirely right")

STYLE = """
a{color:var(--ok)}
.card h2 a{color:inherit;text-decoration:none}
.card h2 a:hover{text-decoration:underline}
.card>.quiet{font-size:13.5px;margin-top:8px;max-width:80ch}
.more{margin-top:16px;font-weight:600;font-size:13px}
nav .links{display:flex;align-items:center;gap:14px;font-size:13px;font-weight:600}
nav .links>a{text-decoration:none}
"""


def check(plan):
    """The plan, or a ValueError that names what is wrong with it."""
    if not isinstance(plan, dict) or not isinstance(plan.get("pages"), list) or not plan["pages"]:
        raise ValueError("a site plan needs a list of pages")
    repository = plan.get("repository")
    if repository is not None:
        address = urlsplit(repository) if isinstance(repository, str) else None
        if not address or address.scheme != "https" or not address.hostname:
            raise ValueError("repository must be an https address")
    if not isinstance(plan.get("updated", ""), str):
        raise ValueError("updated must be text")
    names = set()
    for entry in plan["pages"]:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not NAME.fullmatch(name) or name == "index" or name in names:
            raise ValueError(f"a page needs its own name in lower-case letters, digits and hyphens, got {name!r}")
        names.add(name)
        if not isinstance(entry.get("title"), str) or not entry["title"].strip():
            raise ValueError(f"page {name} needs a title")
        if not isinstance(entry.get("about", ""), str):
            raise ValueError(f"page {name}: about must be text")
        paths = entry.get("campaigns")
        if not isinstance(paths, list) or not paths or not all(isinstance(path, str) for path in paths):
            raise ValueError(f"page {name} needs a list of campaign directories")
    return plan


def summary_of(paths, base=Path(".")):
    """One summary over campaigns that hold the same suites at different seeds."""
    summaries = [campaign.summarize(Path(base) / path) for path in paths]
    return summaries[0] if len(summaries) == 1 else campaign.combine(summaries)


def leading_role(cells):
    """The role that the most of these scanners claim, and the first of them on a tie."""
    claimed = {role: {cell["scanner"] for cell in cells if cell["runs"] and role in cell["roles"]} for role in apps.ROLES}
    return max(apps.ROLES, key=lambda role: len(claimed[role]))


def heading(role):
    title, meaning = league.ROLE_TITLES[role]
    return f"<h3>{title}<small>{meaning}</small></h3>"


def headline(summary):
    """One picture of a comparison: exact applications, or precision and whole repositories by size.

    The role is chosen among the scanners that the picture shows, so a page
    never opens on a role that none of them claims.
    """
    grouped = {suite_id: suite for suite_id, suite in summary["suites"].items() if "groups" in suite}
    if grouped:
        out = []
        for suite_id, suite in grouped.items():
            cells = [cell for cell in summary["cells"].values() if cell["suite"] == suite_id and cell["runs"]]
            role = leading_role(cells)
            out.append(heading(role) + league.role_charts(suite, cells, role, HEADLINES))
        return "".join(out)
    role = leading_role(summary["cells"].values())
    rows = [row for row in league.overall(summary, role) if row["value"] is not None]
    return (heading(role) + league.bar_rows([(row["label"], row["gaps"], row["value"], None, None) for row in rows])
            + '<p class="quiet">The share of applications answered exactly: no algorithm missed and none added.</p>')


def front(plan, summaries):
    """The front page: what the benchmark is, then one card per comparison."""
    grouped = any("groups" in suite for summary in summaries for suite in summary["suites"].values())
    style = league.STYLE + (league.REPOSITORY_STYLE if grouped else "") + STYLE
    repository = plan.get("repository")
    links = f'<a href="{escape(repository)}">Source and method</a>' if repository else ""
    out = [
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>CBOM Bench results</title><style>{style}</style>",
        f'<nav><div class="brand">CBOM Bench</div><div class="links">{links}<div id="theme" role="group" aria-label="Color theme">'
        '<button value="light">Light</button><button value="dark">Dark</button></div></div></nav><main><header>',
        "<h1>How well do scanners find the cryptography in source code?</h1>",
        '<p class="purpose">CBOM Bench generates source code, derives the right answers from its bytes with an '
        "independent verifier, and scores what each scanner claims. Blue is a share answered right.</p>"
        '</header><section class="stack">',
    ]
    for entry, summary in zip(plan["pages"], summaries):
        address = f'{entry["name"]}.html'
        about = f'<p class="quiet">{escape(entry["about"])}</p>' if entry.get("about") else ""
        out.append(
            f'<div class="card"><h2><a href="{address}">{escape(entry["title"])}</a></h2>'
            f'<p class="meta">{" · ".join(league.facts(summary))}</p>{about}{headline(summary)}'
            f'<p class="more"><a href="{address}">Open the full comparison</a></p></div>'
        )
    updated = f' Updated {escape(plan["updated"])}.' if plan.get("updated") else ""
    out.append("</section><footer>A scanner sees only the generated sources. Decisions the benchmark cannot verify "
               f"are left out of every figure. A failed scan has no score and is never counted as an empty answer.{updated}"
               f"</footer></main><script>{league.SCRIPT}</script></html>")
    return "".join(out)


def build(output, plan, base=Path(".")):
    """Write the front page and every comparison page. Returns the files written."""
    plan = check(plan)
    summaries = [summary_of(entry["campaigns"], base) for entry in plan["pages"]]
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    written = []
    for entry, summary in zip(plan["pages"], summaries):
        written.append(output / f'{entry["name"]}.html')
        written[-1].write_text(league.page(summary, home="index.html"))
    written.append(output / "index.html")
    written[-1].write_text(front(plan, summaries))
    # Tell GitHub Pages to serve the files as they are.
    (output / ".nojekyll").write_text("")
    return written
