"""The comparison page of a campaign: one offline HTML file, graphics first.

It draws only what ``campaign.summarize`` measured. A scanner that makes no
claim for a role has no bar there, and one with fewer completed repeats than
planned says so beside its name.
"""

from html import escape

from . import apps

ROLE_TITLES = {
    "present": ("What the code holds", "An algorithm named to a cryptographic library by live code, run or not."),
    "uses": ("What the entry point runs", "An algorithm actually invoked when the application starts."),
}
TRAIT_TITLES = {
    "direct": "called in the entry file", "cross-file": "called in another file",
    "chain": "three or more files deep", "flow": "name comes from elsewhere in the file",
    "flow-cross-file": "name comes from another file", "constructed": "name is built at run time",
    "dead-call": "call that never runs", "unselected": "constructor stored, never called",
    "comment": "only in a comment", "string": "only in a string",
    "identifier": "only in an identifier", "fake-api": "project's own look-alike",
}

STYLE = """
:root{--surface:#fff;--panel:#f6f6f6;--text:#191919;--muted:#666;--grid:#e7e7e7;--match:#257de0;--error:#dc3c3d;--track:#efefef}
@media (prefers-color-scheme:dark){:root{--surface:#191919;--panel:#222;--text:#efefef;--muted:#9c9c9c;--grid:#303030;--match:#338ced;--error:#e25c5d;--track:#2a2a2a}}
*{box-sizing:border-box}body{margin:0;background:var(--surface);color:var(--text);font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 20px 80px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:21px;margin:56px 0 2px;padding-top:20px;border-top:1px solid var(--grid)}
h3{font-size:16px;margin:30px 0 2px}p{margin:4px 0 12px}.muted{color:var(--muted)}
.hero{display:flex;gap:36px;flex-wrap:wrap;margin:22px 0 8px}.hero div{min-width:150px}
.hero b{display:block;font-size:40px;line-height:1.1;font-variant-numeric:tabular-nums}.hero span{color:var(--muted)}
.bars{display:grid;grid-template-columns:minmax(150px,230px) 1fr 250px;gap:7px 12px;align-items:center;margin:10px 0 4px}
.bars .name{text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bars .name small{color:var(--muted)}
.track{position:relative;height:18px;background:var(--track);border-radius:4px}
.fill{position:absolute;left:0;top:0;bottom:0;border-radius:4px;background:var(--match)}
.fill.error{background:var(--error)}
.range{position:absolute;top:8px;height:2px;background:var(--text);opacity:.75}
.range:before,.range:after{content:"";position:absolute;top:-4px;width:2px;height:10px;background:var(--text)}
.range:before{left:0}.range:after{right:0}
.value{font-variant-numeric:tabular-nums}.value small{color:var(--muted)}
.none{color:var(--muted);font-style:italic}
.grid{border-collapse:separate;border-spacing:2px;margin:10px 0 4px;width:100%}
.grid th{font-weight:500;font-size:12px;color:var(--muted);text-align:center;vertical-align:bottom;padding:2px 3px;line-height:1.2}
.grid th.name{text-align:right;font-size:14px;color:var(--text);white-space:nowrap;padding-right:8px}
.grid td{height:30px;min-width:52px;text-align:center;font-size:12px;border-radius:4px;font-variant-numeric:tabular-nums;color:var(--text);background:var(--track)}
.grid .group{font-size:12px;color:var(--text);border-bottom:2px solid var(--grid);padding-bottom:3px}
.legend{display:flex;gap:18px;flex-wrap:wrap;font-size:13px;color:var(--muted);margin:6px 0}
.legend i{display:inline-block;width:12px;height:12px;border-radius:3px;vertical-align:-1px;margin-right:5px}
details{margin:14px 0}summary{cursor:pointer;color:var(--muted)}
table.numbers{border-collapse:collapse;font-size:13px;margin:8px 0;width:100%}
table.numbers th,table.numbers td{padding:4px 8px;border-bottom:1px solid var(--grid);text-align:right;font-variant-numeric:tabular-nums}
table.numbers th:first-child,table.numbers td:first-child,table.numbers th:nth-child(2),table.numbers td:nth-child(2){text-align:left}
"""


def mean(values):
    values = [value for value in values if value is not None]
    return sum(values) / len(values) if values else None


def percent(value, digits=1):
    return "–" if value is None else f"{100 * value:.{digits}f}%"


def bar_rows(rows, error=False):
    """rows: (name, note, value, low, high, text). value None draws no bar."""
    out = ['<div class="bars">']
    for name, note, value, low, high, text in rows:
        out.append(f'<div class="name" title="{escape(name)}">{escape(name)}</div>')
        text = " · ".join(part for part in (text, note) if part)
        if value is None:
            out.append(f'<div class="none">{escape(text)}</div><div></div>')
            continue
        spread = ""
        if low is not None and high - low > 0.002:
            spread = f'<div class="range" style="left:{100 * low:.2f}%;width:{100 * (high - low):.2f}%"></div>'
        title = f"{name}: {percent(value)}" + (f", runs from {percent(low)} to {percent(high)}" if low is not None else "")
        out.append(
            f'<div class="track" title="{escape(title)}"><div class="fill{" error" if error else ""}" '
            f'style="width:{max(0.4, 100 * value):.2f}%"></div>{spread}</div>'
            f'<div class="value">{percent(value)}{f" <small>{escape(text)}</small>" if text else ""}</div>'
        )
    out.append("</div>")
    return "".join(out)


def note(cell, seeds=()):
    """What is missing: runs that were planned, and seeds the scanner never saw."""
    parts = []
    if cell["completed"] != cell["planned"]:
        parts.append(f"{cell['completed']} of {cell['planned']} runs")
    seen = {run.get("seed") for run in cell["runs"]}
    if cell["runs"] and len(seen) < len(seeds):
        parts.append(f"{len(seen)} of {len(seeds)} seeds")
    return ", ".join(parts)


def spread(runs, value):
    """The mean over seeds of each seed's mean, then the lowest and highest single run.

    A seed with twenty repeats weighs the same as a seed with one.
    """
    seeds = {}
    for run in runs:
        number = value(run)
        if number is not None:
            seeds.setdefault(run.get("seed"), []).append(number)
    if not seeds:
        return None, None, None
    everything = [number for numbers in seeds.values() for number in numbers]
    return mean([mean(numbers) for numbers in seeds.values()]), min(everything), max(everything)


def exact(cell, role, cases):
    return spread(cell["runs"], lambda run: run["roles"][role]["exact_files"] / cases if role in run["roles"] else None)


def trait_cells(cell, role, order):
    """Per trait, the share found of what is there or the share claimed of what is not."""
    totals = {}
    for run in cell["runs"]:
        for trait, numbers in run["roles"].get(role, {}).get("traits", {}).items():
            row = totals.setdefault(trait, [0, 0, 0, 0])
            for index, key in enumerate(("positives", "found", "negatives", "claimed")):
                row[index] += numbers[key]
    cells = []
    for trait in order:
        positives, found, negatives, claimed = totals.get(trait, (0, 0, 0, 0))
        if positives:
            share, kind = found / positives, "match"
        elif negatives:
            share, kind = claimed / negatives, "error"
        else:
            cells.append("<td></td>")
            continue
        shade = f"color-mix(in srgb,var(--{kind}) {round(8 + 82 * share)}%,var(--surface))"
        ink = "#fff" if share > 0.55 else "var(--text)"
        what = "found" if kind == "match" else "wrongly claimed"
        cells.append(
            f'<td style="background:{shade};color:{ink}" title="{escape(TRAIT_TITLES[trait])}: {what} '
            f'{found if kind == "match" else claimed} of {positives or negatives} over all runs">{percent(share, 0)}</td>'
        )
    return "".join(cells)


def trait_grid(cells, role, counts):
    order = [trait for trait in apps.TRAITS if counts.get(trait)]
    positive = set(apps.USED_TRAITS) | (set(apps.LATENT_TRAITS) if role == "present" else set())
    there = [trait for trait in order if trait in positive]
    absent = [trait for trait in order if trait not in positive]
    head = (
        f'<tr><th></th><th class="group" colspan="{len(there)}">really there: share found</th>'
        f'<th class="group" colspan="{len(absent)}">not there: share wrongly claimed</th></tr><tr><th></th>'
        + "".join(f"<th>{escape(TRAIT_TITLES[trait])}</th>" for trait in there + absent) + "</tr>"
    )
    body = "".join(
        f'<tr><th class="name">{escape(cell["label"])}</th>{trait_cells(cell, role, there + absent)}</tr>'
        for cell in cells if role in cell["roles"]
    )
    return f'<table class="grid">{head}{body}</table>'


def numbers_table(cells, cases):
    rows = []
    for cell in cells:
        for role in cell["roles"]:
            runs = [run for run in cell["runs"] if role in run["roles"]]
            def figures(key, scale=1.0):
                value, low, high = spread(runs, lambda run: None if run["roles"][role][key] is None else run["roles"][role][key] / scale)
                if value is None:
                    return "–"
                return f"{percent(value)} <span class='muted'>{percent(low)}–{percent(high)}</span>"
            pairs = runs[0]["roles"][role]["pairs_total"] if runs else 1
            rows.append(
                f"<tr><td>{escape(cell['label'])}</td><td>{role}</td><td>{cell['completed']}/{cell['planned']}</td>"
                f"<td>{len({run.get('seed') for run in runs})}</td>"
                f"<td>{figures('precision')}</td><td>{figures('recall')}</td><td>{figures('f1')}</td>"
                f"<td>{figures('exact_files', cases)}</td><td>{figures('pairs_correct', pairs)}</td>"
                f"<td>{cell['moved'].get(role, 0):,}</td></tr>"
            )
    return (
        '<details><summary>All numbers</summary><table class="numbers"><tr><th>Scanner</th><th>Role</th><th>Runs</th><th>Seeds</th>'
        "<th>Precision</th><th>Recall</th><th>F1</th><th>Projects exact</th><th>Twin pairs right</th>"
        "<th>Answers that changed between runs</th></tr>" + "".join(rows) + "</table>"
        '<p class="muted">Each cell is the mean over seeds of each seed\'s mean, then the lowest and highest single run. '
        "An answer changed when a scanner claimed an algorithm for a project in some runs of one seed and not in others.</p></details>"
    )


def duration(seconds):
    if seconds < 90:
        return f"{seconds:.0f} s" if seconds >= 10 else f"{seconds:.1f} s"
    return f"{seconds / 60:.0f} min" if seconds < 5400 else f"{seconds / 3600:.1f} h"


def reported(run):
    return (run["scanner"] or {}).get("reported") or {}


def effort_table(summary):
    """What one run costs each scanner: time on the wall clock, tokens and money, per 1,000 applications."""
    suites, rows = summary["suites"], []

    def tokens_of(run):
        return sum(value for key, value in reported(run).items() if key.endswith("tokens") and isinstance(value, (int, float)))

    def rate(pairs, scale=1):
        """Sum of each suite's mean over the suites that have the figure, per application."""
        pairs = [(cases, value) for cases, value in pairs if value]
        return scale * sum(value for _, value in pairs) / sum(cases for cases, _ in pairs) if pairs else None

    for name in summary["scanners"]:
        cells = [cell for cell in summary["cells"].values() if cell["scanner"] == name and cell["runs"]]
        if not cells:
            continue
        sized = [(suites[cell["suite"]]["cases"], cell) for cell in cells]
        # A run that reused saved answers after an interruption says nothing about time.
        seconds = rate([(n, mean([run["seconds"] for run in cell["runs"] if not reported(run).get("cached")])) for n, cell in sized], 1000)
        tokens = rate([(n, mean([tokens_of(run) for run in cell["runs"]])) for n, cell in sized])
        cost = rate([(n, mean([reported(run).get("cost_usd") for run in cell["runs"]])) for n, cell in sized], 1000)
        rows.append(
            f"<tr><td>{escape(cells[0]['label'])}</td><td>{escape(cells[0].get('compute') or '–')}</td>"
            f"<td>{sum(n for n, _ in sized):,}</td><td>{duration(seconds) if seconds else '–'}</td>"
            f"<td>{f'{tokens:,.0f}' if tokens else '–'}</td><td>{f'${cost:,.2f}' if cost else '–'}</td></tr>"
        )
    machines = []
    for machine in summary.get("machines", []):
        if machine.get("cpus"):
            parts = [machine.get("cpu") or machine["machine"], f"{machine['cpus']} CPUs"]
            parts += [f"{machine['memory_gb']:.0f} GB memory"] if machine.get("memory_gb") else []
            parts += machine.get("gpus") or ["no GPU reported"]
        else:
            parts = [machine["machine"], "hardware not recorded"]
        machines.append(f"{machine['runs']:,} runs on {escape(', '.join(parts))} ({escape(machine['platform'])})")
    return (
        "<h3>What one run takes</h3><p class='muted'>Per 1,000 applications, mean over completed runs.</p>"
        '<table class="numbers"><tr><th>Scanner</th><th>Where it computes</th><th>Applications scanned</th><th>Time</th>'
        "<th>Tokens per application</th><th>Cost</th></tr>" + "".join(rows) + "</table>"
        '<p class="muted">Time is on the wall clock and includes waiting while other scanners shared the machine; '
        "model scanners send several requests at once. Cost is the price the model client reports for its requests. "
        "A scanner whose model runs on the machine itself has no such price: its whole cost is the machine for the time shown, "
        "where a remote model's time is only the wait for answers. " + "; ".join(machines) + ".</p>"
    )


def page(summary):
    suites, cells = summary["suites"], summary["cells"]
    order = summary["scanners"]
    seeds = sorted({seed for suite in suites.values() for seed in suite.get("seeds", [suite["seed"]])})
    total = sum(suite["cases"] * len(suite.get("seeds", [0])) for suite in suites.values())
    done = sum(cell["completed"] for cell in cells.values())
    out = [
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>CBOM Bench scanner comparison</title><style>{STYLE}</style><main>",
        "<h1>Which scanner knows what cryptography an application really uses?</h1>",
        '<p class="muted">Small multi-file applications with real calls, dead code, names that travel through '
        "configuration and look-alikes that are not cryptography. Every answer is checked against a verified one.</p>",
        '<div class="hero">'
        f"<div><b>{total:,}</b><span>applications</span></div>"
        + (f"<div><b>{len(seeds)}</b><span>seeds, each a new draw of every suite</span></div>" if len(seeds) > 1 else "") +
        f"<div><b>{len(order)}</b><span>scanners</span></div>"
        f"<div><b>{summary['repeats']}</b><span>runs planned for each{' at the first seed' if len(seeds) > 1 else ''}</span></div>"
        f"<div><b>{done:,}</b><span>scored runs so far</span></div></div>",
    ]
    # One overall picture first: projects answered exactly, all suites together.
    for role in apps.ROLES:
        title, meaning = ROLE_TITLES[role]
        rows = []
        for name in order:
            mine = [cell for cell in cells.values() if cell["scanner"] == name]
            scored = [(cell, exact(cell, role, suites[cell["suite"]]["cases"])[0]) for cell in mine]
            scored = [(cell, value) for cell, value in scored if value is not None]
            label = mine[0]["label"] if mine else name
            if not scored:
                rows.append((label, "", None, None, None, "makes no claim about this" if any(c["runs"] for c in mine) else "no completed run yet"))
                continue
            weight = sum(suites[cell["suite"]]["cases"] for cell, _ in scored)
            value = sum(value * suites[cell["suite"]]["cases"] for cell, value in scored) / weight
            missing = len(suites) - len(scored)
            seen = {run.get("seed") for cell, _ in scored for run in cell["runs"]}
            gaps = [f"{len(scored)} of {len(suites)} suites"] if missing else []
            gaps += [f"{len(seen)} of {len(seeds)} seeds"] if len(seen) < len(seeds) else []
            rows.append((label, ", ".join(gaps), value, None, None, ""))
        out.append(f"<h3>{title}: applications answered exactly</h3><p class='muted'>{meaning} "
                   "Exact means no algorithm missed and none added, over all suites the scanner completed.</p>")
        out.append(bar_rows(rows))
    out.append('<div class="legend"><span><i style="background:var(--match)"></i>right</span>'
               '<span><i style="background:var(--error)"></i>wrong</span>'
               f"<span>black line: lowest to highest run{', over all seeds' if len(seeds) > 1 else ''}</span></div>")
    out.append(effort_table(summary))

    for suite_id, suite in suites.items():
        mine = [cells[f"{suite_id}/{name}"] for name in order if f"{suite_id}/{name}" in cells]
        out.append(f"<h2>{escape(suite['title'])}</h2><p class='muted'>{suite['cases']:,} applications in "
                   f"{suite['pairs']:,} twin pairs · {suite_id} · "
                   + ("seed " if len(suite.get("seeds", [0])) == 1 else f"{len(suite['seeds'])} seeds: ")
                   + ", ".join(str(seed) for seed in suite.get("seeds", [suite["seed"]])) + "</p>")
        for role in apps.ROLES:
            title, _ = ROLE_TITLES[role]
            rows, pairs = [], []
            for cell in mine:
                value, low, high = exact(cell, role, suite["cases"])
                missing = "makes no claim about this" if cell["runs"] else "no completed run yet"
                rows.append((cell["label"], note(cell, suite.get("seeds", ())), value, low, high, missing if value is None else ""))
                both = spread(cell["runs"], lambda run: run["roles"][role]["pairs_correct"] / run["roles"][role]["pairs_total"]
                              if role in run["roles"] else None)
                pairs.append((cell["label"], "", *both, missing if both[0] is None else ""))
            if all(row[2] is None for row in rows):
                continue
            out.append(f"<h3>{title}: applications answered exactly</h3>{bar_rows(rows)}")
            out.append(f"<h3>{title}: where each scanner breaks</h3>{trait_grid(mine, role, suite['traits'])}")
            out.append(f"<h3>{title}: twin pairs with both answers right</h3>"
                       "<p class='muted'>Twins differ by one small edit. Getting both right shows the scanner "
                       f"saw the edit and did not guess.</p>{bar_rows(pairs)}")
        out.append(numbers_table(mine, suite["cases"]))
    out.append('<p class="muted">Decisions the benchmark cannot verify, such as the hash inside a key derivation '
               "that the code never names, are left out of every figure.</p></main></html>")
    return "".join(out)
