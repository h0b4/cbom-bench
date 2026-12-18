"""The comparison page of a campaign: one offline HTML file, graphics first.

It draws only what ``campaign.summarize`` measured and says each thing once.
A scanner that makes no claim for a role has no bar there, and one with fewer
completed repeats than planned says so beside its name. The look follows
``explorer.html``: cards on a tinted page, blue for a match, red for an error.
"""

from collections import Counter
from html import escape

from . import apps

ROLE_TITLES = {
    "present": ("What the code holds", "An algorithm named to a cryptographic library by live code, run or not."),
    "uses": ("What the entry point runs", "An algorithm actually invoked when the application starts."),
}
TRAIT_TITLES = apps.TRAIT_TITLES

# The colours and type of explorer.html. Keep the two in step.
STYLE = """
*{box-sizing:border-box}
:root{--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--mono:ui-monospace,"SFMono-Regular",Consolas,"Liberation Mono",monospace}
body{color-scheme:light;--bg:#f4f5f7;--card:#fff;--soft:#f1f3f6;--line:#e1e4e9;--axis:#b9bfc9;--ink:#14171c;--text:#2c323b;--muted:#5a6370;--ok:#257de0;--bad:#dc3c3d}
body[data-theme=dark]{color-scheme:dark;--bg:#0d0f13;--card:#171a20;--soft:#1f232b;--line:#2a2f38;--axis:#4a515c;--ink:#eceef2;--text:#d0d5dd;--muted:#9aa3af;--ok:#338ced;--bad:#e5484d}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 var(--sans)}
main,nav{width:min(1120px,calc(100% - 32px));margin:auto}
nav{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:14px 0 12px;border-bottom:1px solid var(--line)}
.brand{font-weight:700;font-size:16px;letter-spacing:-.01em;display:flex;align-items:center;gap:9px}
.brand::before{content:"";width:12px;height:12px;border-radius:3px;background:var(--ok)}
#theme{display:flex;gap:2px;padding:3px;border:1px solid var(--line);border-radius:10px;background:var(--card)}
#theme button{font:600 12px/1.5 var(--sans);border:0;background:none;border-radius:7px;padding:6px 10px;color:var(--muted);cursor:pointer}
#theme button:hover{color:var(--ink)}
#theme [aria-pressed=true]{color:var(--card);background:var(--ink)}
:focus-visible{outline:2px solid var(--ok);outline-offset:2px;border-radius:4px}
header{padding:24px 0 18px}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(24px,3.2vw,32px);line-height:1.15;letter-spacing:-.02em;font-weight:700;margin:6px 0 10px;text-wrap:balance}
h2{font-size:16px;line-height:1.3;letter-spacing:-.01em}
h3{font-size:13px;line-height:1.4;font-weight:650;margin:16px 0 10px;padding-top:14px;border-top:1px solid var(--line)}
h3 small{font-weight:400;margin-left:8px}
h1,h2,h3,p{overflow-wrap:anywhere}
small,footer,.quiet,.read{color:var(--muted)}
small{font-size:12px}
.meta{font:12px/1.4 var(--mono);color:var(--muted)}
.purpose{font-size:16px;color:var(--muted);max-width:72ch}
.verdict{font-size:18px;font-weight:650;line-height:1.35;margin-top:12px;max-width:72ch}
.stack{display:grid;gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;min-width:0;padding:18px}
.card>h2+.meta{margin-top:4px}
.quiet{font-size:12.5px;margin-top:10px;max-width:100ch}
.read{font-size:13px;max-width:100ch;margin:4px 2px 0}
.bars{display:grid;grid-template-columns:minmax(120px,250px) minmax(0,1fr) 58px;gap:8px 14px;align-items:center}
.name{font-size:13px;font-weight:600;line-height:1.25}
.name small{display:block;font-weight:400}
.track{position:relative;height:12px;background:var(--soft);border-radius:4px}
.fill{position:absolute;left:0;top:0;bottom:0;border-radius:4px;background:var(--ok)}
.range{position:absolute;top:5px;height:2px;background:var(--ink)}
.range:before,.range:after{content:"";position:absolute;top:-3px;width:2px;height:8px;background:var(--ink)}
.range:before{left:0}.range:after{right:0}
.value{font-size:13px;font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}
.scroll{overflow-x:auto}
table{width:100%;text-align:left}
.grid{border-collapse:separate;border-spacing:2px;font-size:12px;font-variant-numeric:tabular-nums}
.grid thead th{font-weight:500;font-size:11.5px;color:var(--muted);vertical-align:bottom;padding:2px 3px;line-height:1.25;text-align:center}
.grid thead tr+tr th{max-width:62px}
.grid thead th.left{text-align:left;font-weight:600;color:var(--text)}
.grid thead th.group{color:var(--text);font-weight:600;border-bottom:2px solid var(--line);padding-bottom:4px}
.grid tbody th{position:sticky;left:0;z-index:1;background:var(--card);min-width:150px;max-width:200px;padding:4px 10px 4px 0}
.grid td{height:30px;min-width:42px;text-align:center;border-radius:4px}
.grid td.bar{min-width:118px;padding:0 10px 0 0}
.mini{display:flex;align-items:center;gap:8px}
.mini .track{flex:1;min-width:50px}
.mini span{min-width:50px;text-align:right;font-size:12.5px}
.mini small{display:block;color:var(--muted);font-size:10.5px;white-space:nowrap}
.numbers{border-collapse:collapse;font-size:13px;margin-top:8px;min-width:760px}
.numbers th,.numbers td{padding:7px 8px;border-bottom:1px solid var(--line);text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.numbers th{font-weight:600;color:var(--muted);font-size:12.5px;white-space:normal;vertical-align:bottom}
.numbers th:first-child,.numbers td:first-child,.numbers th:nth-child(2),.numbers td:nth-child(2){text-align:left;white-space:normal}
.numbers td:first-child{font-weight:600}
.numbers tr:last-child td{border-bottom:0}
footer{padding:18px 0 28px;font-size:12px;max-width:100ch;overflow-wrap:anywhere}
@media(max-width:640px){
 header{padding:18px 0 14px}.card{padding:14px}.verdict{font-size:16px}
 .bars{grid-template-columns:minmax(0,1fr) 58px;gap:4px 12px}
 .bars .name{grid-column:1/-1;margin-top:8px}
 .grid tbody th{min-width:110px;max-width:110px}
}
@media print{
 body,body[data-theme=dark]{color-scheme:light;--bg:#fff;--card:#fff;--soft:#eee;--line:#bbb;--ink:#111;--text:#111;--muted:#444;--ok:#257de0;--bad:#dc3c3d}
 #theme{display:none}.card{break-inside:avoid}
 .fill,.grid td{print-color-adjust:exact;-webkit-print-color-adjust:exact}
}
"""

# The page follows the system setting until a reader picks a theme.
SCRIPT = """
function theme(name){
  document.body.dataset.theme=name;
  for(const b of document.getElementById('theme').children) b.setAttribute('aria-pressed',String(b.value===name));
}
for(const b of document.getElementById('theme').children) b.onclick=()=>theme(b.value);
theme(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
"""


def mean(values):
    values = [value for value in values if value is not None]
    return sum(values) / len(values) if values else None


def percent(value, digits=1):
    return "–" if value is None else f"{100 * value:.{digits}f}%"


def series(items):
    """Names in a sentence. A name that holds a comma is set off with semicolons."""
    items = list(items)
    if any("," in item for item in items):
        return "; ".join(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def seed_list(seeds):
    """``seed 42``, ``2 seeds: 42, 43`` or, for a long unbroken run, ``20 seeds: 42–61``."""
    seeds = sorted(seeds)
    if len(seeds) == 1:
        return f"seed {seeds[0]}"
    if len(seeds) > 3 and seeds[-1] - seeds[0] == len(seeds) - 1:
        return f"{len(seeds)} seeds: {seeds[0]}–{seeds[-1]}"
    return f"{len(seeds)} seeds: " + ", ".join(str(seed) for seed in seeds)


def track(value, low=None, high=None):
    """A bar, with a line from the lowest to the highest run when they differ."""
    whisker = ""
    if low is not None and high - low > 0.002:
        whisker = f'<i class="range" style="left:{100 * low:.2f}%;width:{100 * (high - low):.2f}%"></i>'
    return f'<div class="track"><i class="fill" style="width:{max(0.4, 100 * value):.2f}%"></i>{whisker}</div>'


def ranged(low, high):
    """The lowest and highest run under a mean, when they differ by more than rounding."""
    if low is None or high - low <= 0.002:
        return ""
    return f"<small>{100 * low:.1f}–{100 * high:.1f}</small>"


def bar_rows(rows):
    """rows: (name, what is missing, value, low, high)."""
    out = ['<div class="bars">']
    for name, gaps, value, low, high in rows:
        out.append(
            f'<div class="name">{escape(name)}{f"<small>{escape(gaps)}</small>" if gaps else ""}</div>'
            f"<div>{track(value, low, high)}</div>"
            f'<div class="value">{percent(value)}</div>'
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


def twins(cell, role):
    return spread(
        cell["runs"],
        lambda run: run["roles"][role]["pairs_correct"] / run["roles"][role]["pairs_total"] if role in run["roles"] else None,
    )


def all_seeds(summary):
    return sorted({seed for suite in summary["suites"].values() for seed in suite.get("seeds", [suite["seed"]])})


def overall(summary, role):
    """Each scanner over every suite it completed: applications answered exactly, weighted by suite size."""
    suites, seeds, rows = summary["suites"], all_seeds(summary), []
    for name in summary["scanners"]:
        mine = [cell for cell in summary["cells"].values() if cell["scanner"] == name]
        row = {"label": mine[0]["label"] if mine else name, "value": None, "gaps": "", "ran": any(cell["runs"] for cell in mine)}
        scored = [(cell, exact(cell, role, suites[cell["suite"]]["cases"])[0]) for cell in mine]
        scored = [(cell, value) for cell, value in scored if value is not None]
        if scored:
            weight = sum(suites[cell["suite"]]["cases"] for cell, _ in scored)
            seen = {run.get("seed") for cell, _ in scored for run in cell["runs"]}
            gaps = [f"{len(scored)} of {len(suites)} suites"] if len(scored) < len(suites) else []
            gaps += [f"{len(seen)} of {len(seeds)} seeds"] if len(seen) < len(seeds) else []
            row.update(
                value=sum(value * suites[cell["suite"]]["cases"] for cell, value in scored) / weight,
                gaps=", ".join(gaps), whole=len(scored) == len(suites),
            )
        rows.append(row)
    return rows


def verdict(summary):
    """Who answers the most applications exactly in each role, among scanners that ran every suite."""
    found = []
    for role in apps.ROLES:
        rows = [row for row in overall(summary, role) if row["value"] is not None]
        rows = [row for row in rows if row["whole"]] or rows
        if not rows:
            continue
        best = max(row["value"] for row in rows)
        leaders = [row for row in rows if percent(row["value"]) == percent(best)]
        gaps = {row["gaps"] for row in leaders}
        short = f" on {gaps.pop()}" if len(gaps) == 1 and "" not in gaps else ""
        verb = "answers" if len(leaders) == 1 else "answer"
        found.append((ROLE_TITLES[role][0], f"{series(row['label'] for row in leaders)} {verb}", percent(best), short))
    if len(found) > 1 and len({(who, short) for _, who, _, short in found}) == 1:
        shares = " and ".join(f"{share} for {title[0].lower()}{title[1:]}" for title, _, share, _ in found)
        return f"{found[0][1]} the most applications exactly: {shares}{',' + found[0][3] if found[0][3] else ''}."
    return " ".join(f"{title}: {who} the most applications exactly, {share}{short}." for title, who, share, short in found)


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
            share, kind = found / positives, "ok"
        elif negatives:
            share, kind = claimed / negatives, "bad"
        else:
            cells.append("<td></td>")
            continue
        shade = f"color-mix(in srgb,var(--{kind}) {round(8 + 82 * share)}%,var(--card))"
        ink = "#fff" if share > 0.55 else "var(--ink)"
        what = "found" if kind == "ok" else "wrongly claimed"
        cells.append(
            f'<td style="background:{shade};color:{ink}" title="{what} '
            f'{found if kind == "ok" else claimed:,} of {positives or negatives:,} over all runs">{percent(share, 0)}</td>'
        )
    return "".join(cells)


def suite_table(cells, role, suite):
    """One row per scanner that claims the role: exact applications, twin pairs, then every trait."""
    order = [trait for trait in apps.TRAITS if suite["traits"].get(trait)]
    positive = set(apps.USED_TRAITS) | (set(apps.LATENT_TRAITS) if role == "present" else set())
    there = [trait for trait in order if trait in positive]
    absent = [trait for trait in order if trait not in positive]
    head = (
        '<thead><tr><th rowspan="2"></th><th rowspan="2" class="left">Exact</th><th rowspan="2" class="left">Twin pairs right</th>'
        + (f'<th class="group" colspan="{len(there)}">Really there: share found</th>' if there else "")
        + (f'<th class="group" colspan="{len(absent)}">Not there: share wrongly claimed</th>' if absent else "")
        + "</tr><tr>" + "".join(f"<th>{escape(TRAIT_TITLES[trait])}</th>" for trait in there + absent) + "</tr></thead>"
    )
    body = []
    for cell in cells:
        gaps = note(cell, suite.get("seeds", ()))
        bars = "".join(
            f'<td class="bar"><div class="mini">{track(value, low, high)}<span>{percent(value)}{ranged(low, high)}</span></div></td>'
            for value, low, high in (exact(cell, role, suite["cases"]), twins(cell, role))
        )
        body.append(
            f'<tr><th scope="row" class="name">{escape(cell["label"])}{f"<small>{escape(gaps)}</small>" if gaps else ""}</th>'
            f"{bars}{trait_cells(cell, role, there + absent)}</tr>"
        )
    return f'<div class="scroll"><table class="grid">{head}<tbody>{"".join(body)}</tbody></table></div>'


def duration(seconds):
    if seconds < 90:
        return f"{seconds:.0f} s" if seconds >= 10 else f"{seconds:.1f} s"
    return f"{seconds / 60:.0f} min" if seconds < 5400 else f"{seconds / 3600:.1f} h"


def reported(run):
    return (run["scanner"] or {}).get("reported") or {}


def effort_table(summary):
    """What one run costs each scanner per 1,000 applications, and how many of its answers moved between repeats."""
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
        # Only two runs of one seed can disagree. A scanner that never repeated a seed has no figure.
        repeated = any(count > 1 for cell in cells for count in Counter(run.get("seed") for run in cell["runs"]).values())
        moved = sum(sum(cell["moved"].values()) for cell in cells)
        rows.append(
            f"<tr><td>{escape(cells[0]['label'])}</td><td>{escape(cells[0].get('compute') or '–')}</td>"
            f"<td>{sum(n for n, _ in sized):,}</td><td>{duration(seconds) if seconds else '–'}</td>"
            f"<td>{f'{tokens:,.0f}' if tokens else '–'}</td><td>{f'${cost:,.2f}' if cost else '–'}</td>"
            f"<td>{f'{moved:,}' if repeated else '–'}</td></tr>"
        )
    return (
        '<div class="card"><h2>What one run takes</h2><div class="scroll"><table class="numbers">'
        "<tr><th>Scanner</th><th>Where it computes</th><th>Applications scanned</th><th>Time per 1,000 applications</th>"
        "<th>Tokens per application</th><th>Cost per 1,000 applications</th><th>Answers that changed between repeats</th></tr>"
        + "".join(rows) + "</table></div>"
        '<p class="quiet">Means over completed runs. Time is on the wall clock, shared with the other scanners. '
        "Cost is what the model client reports for its requests. A model that runs on this machine has no such price: "
        "its cost is the machine for the time shown. An answer changed when a scanner claimed an algorithm for an "
        "application in some repeats of one seed and not in others.</p></div>"
    )


def machine_list(summary):
    machines = []
    for machine in summary.get("machines", []):
        if machine.get("cpus"):
            parts = [machine.get("cpu") or machine["machine"], f"{machine['cpus']} CPUs"]
            parts += [f"{machine['memory_gb']:.0f} GB memory"] if machine.get("memory_gb") else []
            parts += machine.get("gpus") or ["no GPU reported"]
        else:
            parts = [machine["machine"], "hardware not recorded"]
        machines.append(f"{machine['runs']:,} runs on {escape(', '.join(parts))} ({escape(machine['platform'])})")
    return "; ".join(machines)


def page(summary):
    suites, cells = summary["suites"], summary["cells"]
    order, seeds = summary["scanners"], all_seeds(summary)
    total = sum(suite["cases"] * len(suite.get("seeds", [0])) for suite in suites.values())
    done = sum(cell["completed"] for cell in cells.values())
    facts = [f"{len(suites)} suites"] if len(suites) > 1 else []
    facts += [f"{total:,} applications"]
    facts += [f"{len(seeds)} seeds, each a new draw of every suite"] if len(seeds) > 1 else []
    facts += [f"{len(order)} scanners", f"{done:,} scored runs"]
    out = [
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>CBOM Bench scanner comparison</title><style>{STYLE}</style>",
        '<nav><div class="brand">CBOM Bench</div><div id="theme" role="group" aria-label="Color theme">'
        '<button value="light">Light</button><button value="dark">Dark</button></div></nav><main><header>',
        f'<p class="meta">{" · ".join(facts)}</p>',
        "<h1>Which scanner knows what cryptography an application really uses?</h1>",
        '<p class="purpose">Small multi-file applications with real calls, dead code, names that travel through '
        "configuration and look-alikes that are not cryptography.</p>",
        f'<p class="verdict">{escape(verdict(summary))}</p></header><section class="stack">',
    ]
    # One overall picture first: applications answered exactly, all suites together.
    out.append('<div class="card"><h2>Applications answered exactly</h2>'
               '<p class="quiet">No algorithm missed and none added, over every suite a scanner completed.</p>')
    for role in apps.ROLES:
        title, meaning = ROLE_TITLES[role]
        rows = overall(summary, role)
        out.append(f"<h3>{title}<small>{meaning}</small></h3>")
        out.append(bar_rows([(row["label"], row["gaps"], row["value"], None, None) for row in rows if row["value"] is not None]))
        silent = [row["label"] for row in rows if row["value"] is None and row["ran"]]
        idle = [row["label"] for row in rows if not row["ran"]]
        absent = [f"{escape(series(silent))} {'makes' if len(silent) == 1 else 'make'} no claim about this."] if silent else []
        absent += [f"{escape(series(idle))} {'has' if len(idle) == 1 else 'have'} no completed run yet."] if idle else []
        if absent:
            out.append(f'<p class="quiet">{" ".join(absent)}</p>')
    out.append("</div>")
    out.append(effort_table(summary))
    out.append('<p class="read">In each suite below, twins are two applications that differ by one small edit. '
               "A pair counts when both answers are right, which shows the scanner saw the edit and did not guess. "
               + ("A figure is the mean over seeds of each seed's mean. " if len(seeds) > 1 else "")
               + "The small figures under a share, and the black line on its bar, span the lowest and highest run.</p>")

    for suite_id, suite in suites.items():
        mine = [cells[f"{suite_id}/{name}"] for name in order if f"{suite_id}/{name}" in cells]
        out.append(f'<div class="card"><h2>{escape(suite["title"])}</h2><p class="meta">{suite_id} · {suite["cases"]:,} applications in '
                   f'{suite["pairs"]:,} twin pairs · {seed_list(suite.get("seeds", [suite["seed"]]))}</p>')
        for role in apps.ROLES:
            scored = [cell for cell in mine if exact(cell, role, suite["cases"])[0] is not None]
            if scored:
                out.append(f"<h3>{ROLE_TITLES[role][0]}</h3>{suite_table(scored, role, suite)}")
        idle = [cell["label"] for cell in mine if not cell["runs"]]
        if idle:
            out.append(f'<p class="quiet">{escape(series(idle))} {"has" if len(idle) == 1 else "have"} no completed run yet.</p>')
        out.append("</div>")
    out.append("</section><footer>Decisions the benchmark cannot verify, such as the hash inside a key derivation "
               f"that the code never names, are left out of every figure. {machine_list(summary)}.</footer></main>"
               f"<script>{SCRIPT}</script></html>")
    return "".join(out)
