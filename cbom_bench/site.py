"""A results site: one comparison page per group of campaigns and a front page.

A site plan names the pages and the campaigns behind each:

    {"repository": "https://example.org/cbom-bench",
     "updated": "21 December 2026",
     "pages": [{"name": "applications", "title": "Small applications",
                "about": "One sentence on what was run.",
                "campaigns": ["runs/campaign", "runs/seed-43"]}]}

A page is the comparison of ``campaign report`` over its campaigns, in larger type
and with a phone layout. The front
page gives every page one picture and a link to the rest. Titles, the two
sentences and the date are the plan's words. The worked example comes from
the CLI demo. All comparison figures come from ``campaign.summarize``.
"""

import re
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from . import apps, campaign, casebook, league, navigation

NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
HEADLINES = ("Precision", "Repositories entirely right")

STYLE = """
a{color:var(--link)}
.card h2 a{color:inherit;text-decoration:none}
.card h2 a:hover{text-decoration:underline}
.card>.quiet{font-size:13.5px;margin-top:8px;max-width:80ch}
.more{margin-top:16px;font-weight:600;font-size:14px}

#method{--found:#1b64be;--extra:#b3261e;--branch:32px}
body[data-theme=dark] #method{--found:#6aabf1;--extra:#ff8585}
.example{display:flex;align-items:center;flex-wrap:wrap;gap:6px 14px;margin-bottom:16px}
.example label,.flow .direct{display:none}
.example input{width:16px;height:16px;accent-color:var(--found);margin:0}
.flow{display:grid;grid-template-columns:minmax(352px,1.6fr) var(--branch) 1fr var(--branch) 1fr;align-items:center}
.flow section{background:var(--soft);border-radius:9px;padding:12px 14px;min-width:0}
.flow h3{font-size:15px;margin:0;border:0;padding:0}
.flow h3 span{font:600 12px var(--mono);color:var(--muted);margin-right:9px}
.flow p{font-size:14px;color:var(--muted);margin-top:4px}
.flow pre{font:13px/1.8 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;margin:10px 0}
.flow pre b{color:var(--found)}
.flow pre span{color:var(--muted)}
.flow pre span b,.flow .extra{color:var(--extra)}
.flow .answer{color:var(--ink);font:600 14px/1.5 var(--mono)}
.flow .answer b{white-space:nowrap}
.flow .match{color:var(--found)}
.flow .match,.flow .extra{font-weight:600}
.flow .match:before,.flow .extra:before{content:"";display:inline-block;width:9px;height:9px;margin-right:7px;border-radius:2px}
.flow .match:before{background:var(--ok)}
.flow .extra:before{border:1.5px solid var(--bad);box-sizing:border-box}
.paths{display:grid;grid-auto-rows:1fr;gap:10px;min-width:0}
.branch{position:relative;height:calc(50% + 5px)}
.branch:before,.branch:after{content:"";position:absolute;box-sizing:border-box;top:50%;width:50%;border-top:2px solid var(--axis)}
.branch:after{inset:0 0 0 50%;border:2px solid var(--axis);border-right:0;border-radius:8px 0 0 8px}
.join{transform:scaleX(-1)}
@supports selector(:has(*)){
 .example label{display:flex;align-items:center;gap:7px;margin-left:auto;cursor:pointer;font-size:13px;font-weight:600}
 #method:has(input:not(:checked)) .mixed{display:none}
 #method:has(input:not(:checked)) .direct{display:block}
}
@media(max-width:900px){
 .flow{grid-template-columns:1fr}
 .paths{grid-template-columns:repeat(2,minmax(0,1fr))}
 .branch{width:calc(50% + 5px);height:var(--branch);justify-self:center}
 .branch:before{inset:0 0 50% 50%;border:0;border-left:2px solid var(--axis)}
 .branch:after{inset:50% 0 0;width:auto;border-right:2px solid var(--axis);border-bottom:0;border-radius:8px 8px 0 0}
 .join{transform:scaleY(-1)}
}
@media(max-width:520px){
 .example label{margin:4px 0 0}
 .example h2{width:100%}
 .flow section{padding:10px}
 .flow .answer{font-size:13px}
}
"""

# The direct and mixed files from the demo differ only in the last line.
# Keep this illustration separate from the campaign data and its scores.
METHOD = """
<section class="card" id="method" aria-labelledby="method-title">
  <div class="example">
    <h2 id="method-title">How CBOM Bench works</h2>
    <span class="meta">python-hash-v1 · seed 42</span>
    <label><input type="checkbox" checked>Include comment</label>
  </div>
  <div class="flow">
    <section>
      <h3><span>01</span>Generate</h3>
      <pre>import hashlib
result = hashlib.<b>sha256</b>(b"abc")<wbr>.hexdigest()
<span class="mixed"># hashlib.<b>sha512</b>(b"abc")<wbr>.hexdigest()</span></pre>
      <p>The manifest stays private.</p>
    </section>
    <div class="branch"></div>
    <div class="paths">
      <section>
        <h3><span>02</span>Verify</h3>
        <p>Which hash does it call?</p>
        <p class="answer">SHA-256</p>
      </section>
      <section>
        <h3><span>03</span>Scan</h3>
        <p>Keyword matches in source</p>
        <p class="answer">SHA-256<span class="mixed">, <b>SHA-512</b></span></p>
      </section>
    </div>
    <div class="branch join"></div>
    <section aria-live="polite" aria-atomic="true">
      <h3><span>04</span>Score</h3>
      <p class="match">SHA-256 found</p>
      <p class="extra mixed">SHA-512 extra</p>
      <p class="mixed">The scanner counted a comment as a call.</p>
      <p class="direct">Exact match. The scanner found the only hash call.</p>
    </section>
  </div>
__MORE__</section>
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
    options = plan.get("casebook", False)
    if isinstance(options, dict):
        attempts, labels = options.get("attempts", {}), options.get("labels", {})
        if (set(options) - {"attempts", "labels"} or not isinstance(attempts, dict) or not isinstance(labels, dict)
                or not all(isinstance(paths, list) and all(isinstance(path, str) for path in paths) for paths in attempts.values())
                or not all(isinstance(names, dict) and all(isinstance(name, str) for name in names.values()) for names in labels.values())):
            raise ValueError("casebook takes attempts, a list of directories for each scanner, "
                             "and labels, new scanner names for each campaign")
    elif not isinstance(options, bool):
        raise ValueError("casebook must be true, false or a table")
    names = {"cases"} if options else set()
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
    return (heading(role) + league.overall_bars(rows)
            + '<p class="quiet">The share of applications answered exactly: no algorithm missed and none added.</p>')


def front(plan, summaries):
    """The front page: what the benchmark is, then one card per comparison."""
    grouped = any("groups" in suite for summary in summaries for suite in summary["suites"].values())
    style = league.STYLE + (league.REPOSITORY_STYLE if grouped else "") + STYLE + navigation.STYLE
    more = ('<p class="more"><a href="cases.html">See every case, scanner by scanner →</a></p>'
            if plan.get("casebook") else "")
    out = [
        '<!doctype html><html lang="en" id="top"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>CBOM Bench results</title><style>{style}</style>",
        navigation.header(plan, "index"), '<main><header>',
        "<h1>How well do scanners find the cryptography in source code?</h1>",
        '<p class="purpose">An independent verifier reads each generated program. CBOM Bench compares '
        'its answer with the claims a scanner makes from the same source.</p>'
        '</header><section class="stack">', METHOD.replace("__MORE__", more),
    ]
    for entry, summary in zip(plan["pages"], summaries):
        address = f'{entry["name"]}.html'
        about = f'<p class="quiet">{escape(entry["about"])}</p>' if entry.get("about") else ""
        out.append(
            f'<div class="card"><h2><a href="{address}">{escape(entry["title"])}</a></h2>'
            f'<p class="meta">{" · ".join(league.facts(summary))}</p>{about}{headline(summary)}'
            f'<p class="more"><a href="{address}" aria-label="Open the full comparison for {escape(entry["title"])}">'
            'Open the full comparison</a></p></div>'
        )
    updated = f' Updated {escape(plan["updated"])}.' if plan.get("updated") else ""
    out.append('</section>' + navigation.end(plan, "index") +
               "<footer>A scanner sees only the generated sources. Decisions the benchmark cannot verify "
               f"are left out of every figure. A failed scan has no score and is never counted as an empty answer.{updated}"
               f"</footer></main><script>{league.SCRIPT}{navigation.SCRIPT}</script></html>")
    return "".join(out)


def build(output, plan, base=Path(".")):
    """Write the front page and every comparison page. Returns the files written."""
    plan = check(plan)
    summaries = [summary_of(entry["campaigns"], base) for entry in plan["pages"]]
    books = list(casebook.catalog(plan, base)) if plan.get("casebook") else None
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    written = []
    for entry, summary in zip(plan["pages"], summaries):
        written.append(output / f'{entry["name"]}.html')
        written[-1].write_text(league.page(summary, plan=plan, entry=entry))
    if books is not None:
        (output / "cases").mkdir(exist_ok=True)
        for entry, script in books:
            written.append(output / entry["file"])
            written[-1].write_text(script, encoding="utf-8")
        for old in set((output / "cases").glob("*.js")) - set(written):
            old.unlink()
        written.append(output / "cases.html")
        written[-1].write_text(casebook.page([entry for entry, _ in books], plan), encoding="utf-8")
    written.append(output / "index.html")
    written[-1].write_text(front(plan, summaries))
    # Tell GitHub Pages to serve the files as they are.
    (output / ".nojekyll").write_text("")
    return written
