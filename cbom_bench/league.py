"""The comparison page of a campaign: one offline HTML file, graphics first.

It draws only what ``campaign.summarize`` measured and says each thing once.
A scanner that makes no claim for a role has no bar there, and one with fewer
completed repeats than planned says so beside its name. The look follows
``explorer.html``: cards on a tinted page, blue for a match, red for an error.
"""

import math
from html import escape

from . import apps, navigation
from .suites import load as load_suite

ROLE_TITLES = {
    "present": ("What the code holds", "An algorithm named to a cryptographic library by live code, run or not."),
    "uses": ("What the entry point runs", "An algorithm actually invoked when the application starts."),
}

def seed_note(seeds):
    """What the small print under a scanner's name counts."""
    if len(seeds) < 2:
        return ""
    return (f" A seed is one freshly generated set of programs, and “1 of {len(seeds)} seeds” means a scanner saw only one "
            f"of the {len(seeds)} sets. A count of runs is how many of the planned repeats finished.")


REPOSITORY_MEANINGS = {
    "present": "An algorithm named by live code in the application or a dependency, run or not.",
    "uses": "An algorithm actually invoked when the repository starts.",
}

# What a scanner's recall by depth is judged on.
BASIS = {"present": "by presence", "uses": "by execution"}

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

REPOSITORY_STYLE = """
.sizes,.depth{table-layout:fixed;min-width:740px;margin-top:10px}
.sizes th:first-child,.depth th:first-child{width:21%}
.sizes thead th.left,.depth thead th.left{font-size:13px;color:var(--ink)}
.sizes .fill{background:var(--fill)}
.sizes .mini span{min-width:60px}
.depth td{background:color-mix(in srgb,var(--ok) var(--shade,0%),var(--card))}
.depth td small{display:block;color:inherit;font-size:11px}
.depth .name small{display:inline}
.depth thead th,.sizes thead th{padding-bottom:6px;border-bottom:1px solid var(--line)}
.grid thead tr+tr th{max-width:none;padding-inline:1px}
.grid:not(.sizes) td.bar{min-width:108px;padding-right:4px}
.mini .track{min-width:44px}
"""

HOME_STYLE = "a.brand{color:inherit;text-decoration:none}"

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


def absence(labels, one, many, listed):
    """Who has nothing to show. Names that hold a comma follow a colon instead of leading the sentence."""
    if not labels:
        return ""
    if len(labels) > 1 and any("," in label for label in labels):
        return f"{listed}: {escape(series(labels))}."
    return f"{escape(series(labels))} {one if len(labels) == 1 else many}."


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


def overall_bars(rows):
    """Best first. A scanner that skipped a suite answered other questions, so it is ranked apart."""
    rows = sorted((row for row in rows if row["value"] is not None), key=lambda row: -row["value"])

    def bars(some):
        return bar_rows([(row["label"], row["gaps"], row["value"], None, None) for row in some])

    whole, part = [row for row in rows if row["whole"]], [row for row in rows if not row["whole"]]
    if not part:
        return bars(whole)
    split = '<p class="partial">Ran only some of the suites, so not directly comparable</p>' if whole else ""
    return (bars(whole) if whole else "") + split + bars(part)


def label_of(text, on=True):
    """A cell's column title, for the phone layout of the site that has no header row."""
    return f' data-label="{escape(text)}"' if on else ""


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
    def share(run):
        if role in run["roles"]:
            row = run["roles"][role]
            total = sum(group["cases"] for group in row["groups"].values()) if "groups" in row else cases
            return row["exact_files"] / total

    return spread(cell["runs"], share)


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
            if len(seen) < len(seeds):
                gaps.append(f"{len(seen)} of {len(seeds)} seeds")
            elif any(len({run.get("seed") for run in cell["runs"]}) < len(suites[cell["suite"]].get("seeds", [0]))
                     for cell, _ in scored):
                gaps.append("fewer seeds on some suites")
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


def trait_cells(cell, role, order, titles=None):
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
        extra = f' class="trait"{label_of(titles[trait])}' if titles else ""
        cells.append(
            f'<td{extra} style="background:{shade};color:{ink}" title="{what} '
            f'{found if kind == "ok" else claimed:,} of {positives or negatives:,} over all runs">{percent(share, 0)}</td>'
        )
    return "".join(cells)


def suite_table(cells, role, suite, package=apps, labels=False):
    """One row per scanner that claims the role: exact applications, twin pairs, then every trait."""
    cells = sorted(cells, key=lambda cell: -exact(cell, role, suite["cases"])[0])
    order = [trait for trait in package.TRAITS if suite["traits"].get(trait) and not trait.startswith("depth-")]
    positive = set(package.USED_TRAITS) | (set(package.LATENT_TRAITS) if role == "present" else set())
    there = [trait for trait in order if trait in positive]
    absent = [trait for trait in order if trait not in positive]
    head = (
        '<thead><tr><th rowspan="2"></th><th rowspan="2" class="left">Exact</th><th rowspan="2" class="left">Twin pairs right</th>'
        + (f'<th class="group" colspan="{len(there)}">Really there: share found</th>' if there else "")
        + (f'<th class="group" colspan="{len(absent)}">Not there: share wrongly claimed</th>' if absent else "")
        + "</tr><tr>" + "".join(f"<th>{escape(package.TRAIT_TITLES[trait])}</th>" for trait in there + absent) + "</tr></thead>"
    )
    body = []
    for cell in cells:
        gaps = note(cell, suite.get("seeds", ()))
        bars = "".join(
            f'<td class="bar"{label_of(title, labels)}><div class="mini">{track(value, low, high)}<span>{percent(value)}{ranged(low, high)}</span></div></td>'
            for title, (value, low, high) in (("Exact", exact(cell, role, suite["cases"])), ("Twin pairs", twins(cell, role)))
        )
        body.append(
            f'<tr><th scope="row" class="name">{escape(cell["label"])}{f"<small>{escape(gaps)}</small>" if gaps else ""}</th>'
            f"{bars}{trait_cells(cell, role, there + absent, package.TRAIT_TITLES if labels else None)}</tr>"
        )
    return f'<div class="scroll"><table class="grid">{head}<tbody>{"".join(body)}</tbody></table></div>'


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def seconds_label(value):
    return f"{value * 1000:.3g} ms" if 0 < value < 1 else f"{value:.3g} s"


def count(value):
    return f"{value:,.2f}".rstrip("0").rstrip(".")


def size_label(group):
    files = group.removesuffix(" files")
    return f"{int(files):,} files" if files.isdecimal() else escape(group)


def size_chart(cells, groups, title, measure, kind="share", seeds=()):
    """One scale across all scanners and sizes, with one observation per run.

    A scanner that ran on fewer of the ``seeds`` says so under its name.
    """
    rows = []
    for cell in cells:
        values = [spread(cell["runs"], lambda run: measure(run, group)) for group in groups]
        if kind == "share" or any(value is not None for value, _, _ in values):
            rows.append((cell, values))
    if not rows:
        return ""
    largest = max((high for _, values in rows for _, _, high in values if high is not None), default=0)
    colour = {"seconds": "muted", "cost": "muted", "false": "bad"}.get(kind, "ok")

    def scale(value):
        if kind == "seconds":
            # The clock rounds to milliseconds. Start one decade below that.
            decades = math.ceil(math.log10(max(largest, .001))) + 4
            return math.log10(max(.0001, value) * 10000) / decades
        if kind == "false":
            return math.log1p(value) / math.log1p(largest or 1)
        if kind == "cost":
            return value / (largest or 1)
        return value

    def label(number, projects):
        if kind == "seconds":
            return seconds_label(number)
        if kind == "cost":
            return f"${number:,.3g}"
        if kind == "false":
            return count(number)
        if kind == "exact":
            return f"{count(number * projects)} / {projects}"
        return percent(number)

    head = f'<th class="left">{title}</th>' + "".join(f"<th>{size_label(group)}</th>" for group in groups)
    body = []
    for cell, values in rows:
        bars = []
        for group, (value, low, high) in zip(groups, values):
            if value is None:
                bars.append(f"<td{label_of(size_label(group))}>–</td>")
                continue
            number, first, last = [label(x, groups[group]) for x in (value, low, high)]
            limits = f"<small>{first}–{last}</small>" if first != last else ""
            bar = track(scale(value), scale(low), scale(high))
            bars.append(f'<td class="bar"{label_of(size_label(group))}><div class="mini">{bar}<span>{number}{limits}</span></div></td>')
        gaps = note(cell, seeds)
        missing = f"<small>{escape(gaps)}</small>" if gaps else ""
        body.append(f'<tr><th scope="row" class="name">{escape(cell["label"])}{missing}</th>{"".join(bars)}</tr>')
    return (
        f'<div class="scroll"><table class="grid sizes" style="--fill:var(--{colour})">'
        f'<thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'
    )


def depth_table(cells, group):
    """Count each seed's positives once, however many repeats the scanner completed."""
    def sample_size(n):
        return "1 positive" if n == 1 else f"{n:,} positives"

    rows = []
    for cell in cells:
        role = "uses" if "uses" in cell["roles"] else "present"
        runs = [run for run in cell["runs"] if role in run["roles"]]
        points = []
        for depth in range(6):
            def trait(run):
                return run["roles"][role]["groups"][group]["traits"].get(f"depth-{depth}", {})

            positives = {run["seed"]: trait(run).get("positives", 0) for run in runs}
            share = spread(runs, lambda run: ratio(trait(run).get("found"), positives[run["seed"]]))
            points.append((sum(positives.values()), share))
        rows.append((cell, role, points))
    head = [f'<th class="left">{size_label(group)}</th>']
    common = []
    for depth in range(6):
        sizes = {points[depth][0] for _, _, points in rows}
        common.append(len(sizes) == 1)
        sample = f"<br>{sample_size(sizes.pop())}" if common[-1] else ""
        head.append(f"<th>Depth {depth}{sample}</th>")
    body = []
    for cell, role, points in rows:
        tiles = []
        for depth, (same, (n, (value, low, high))) in enumerate(zip(common, points)):
            title = label_of(f"Depth {depth}" + (f", {sample_size(n)}" if same else ""))
            if not n:
                tiles.append(f"<td{title}>–</td>")
                continue
            sample = "" if same else f"<small>{sample_size(n)}</small>"
            tiles.append(f'<td{title} style="--shade:{round(5 + 55 * value)}%">{percent(value)}{ranged(low, high)}{sample}</td>')
        body.append(f'<tr><th scope="row" class="name">{escape(cell["label"])} <small>{BASIS[role]}</small></th>{"".join(tiles)}</tr>')
    return (
        '<div class="scroll"><table class="grid depth"><thead><tr>'
        + "".join(head) + '</tr></thead><tbody>' + "".join(body) + "</tbody></table></div>"
    )


SIZE_MEASURES = (
    ("Precision", "share", lambda g: ratio(g["tp"], g["tp"] + g["fp"])),
    ("Recall", "share", lambda g: ratio(g["tp"], g["tp"] + g["fn"])),
    ("False claims per repository<br><small>Fewer is better. Log scale.</small>", "false", lambda g: g["fp"] / g["projects"]),
    ("Repositories entirely right", "exact", lambda g: g["projects_exact"] / g["projects"]),
)


def balance(cell, role):
    """Mean over sizes of the F1 score, which needs both precision and recall."""
    def score(run):
        groups = run["roles"][role]["groups"].values() if role in run["roles"] else ()
        return mean([ratio(2 * g["tp"], 2 * g["tp"] + g["fp"] + g["fn"]) for g in groups])

    return spread(cell["runs"], score)[0]


def ranked(cells):
    """One order for every chart of a repository card, so a scanner keeps its place."""
    return sorted(cells, key=lambda cell: -max((balance(cell, role) or 0 for role in apps.ROLES
                                               if role in cell["roles"]), default=0))


def role_charts(suite, cells, role, only=()):
    """One chart per measure of a role, each with a column per repository size."""
    groups = {group: suite["projects"][group] for group in suite["groups"]}
    scored = ranked(cell for cell in cells if role in cell["roles"])
    out = []
    for title, kind, measure in SIZE_MEASURES:
        if only and title not in only:
            continue

        def metric(run, group):
            if role in run["roles"]:
                return measure(run["roles"][role]["groups"][group])

        out.append(size_chart(scored, groups, title, metric, kind, suite.get("seeds", ())))
    return "".join(out)


def repository_charts(suite, cells, anchor=lambda key, title: ""):
    """Compare like sizes first, then follow executed calls down the dependency chain."""
    groups = {group: suite["projects"][group] for group in suite["groups"]}
    cells = ranked(cells)
    out = []
    for role in apps.ROLES:
        if any(role in cell["roles"] for cell in cells):
            attr = anchor(role, "Inventory" if role == "present" else "Execution")
            out.append(f"<h3{attr}>{ROLE_TITLES[role][0]}<small>{REPOSITORY_MEANINGS[role]}</small></h3>{role_charts(suite, cells, role)}")

    def wall(run, group):
        effort = run["effort"].get(group, {})
        if not effort.get("cached"):
            return effort.get("seconds_median")

    time = size_chart(cells, groups, "Median time · log scale", wall, "seconds")
    cost = size_chart(cells, groups, "Mean cost", lambda run, group: run["effort"].get(group, {}).get("cost_usd"), "cost")
    if time or cost:
        out.append(f'<h3{anchor("effort", "Per repository")}>Per repository</h3>' + time + cost)
    if any(trait.startswith("depth-") for trait in suite["traits"]):
        out.append(f'<h3{anchor("depth", "Dependency depth")}>Recall by dependency depth<small>Depth 0 is first-party code. Depth 5 includes deeper calls.</small></h3>')
        out.append('<p class="quiet">For executed calls, the share found in the right component. '
                   'Scanners that only claim presence get credit for finding the algorithm there.</p>')
        out.extend(depth_table(cells, group) for group in groups)
    return "".join(out)


def duration(seconds):
    if seconds < 90:
        return f"{seconds:.0f} s" if seconds >= 10 else f"{seconds:.1f} s"
    return f"{seconds / 60:.0f} min" if seconds < 5400 else f"{seconds / 3600:.1f} h"


def reported(run):
    return (run["scanner"] or {}).get("reported") or {}


def repository_verdict(summary):
    """Who gets whole repositories right at the largest size measured, and what the rest manage."""
    found = []
    for suite_id, suite in summary["suites"].items():
        if "groups" not in suite:
            continue
        group = suite["groups"][-1]
        total = suite["projects"][group]
        rows = []
        for cell in summary["cells"].values():
            if cell["suite"] != suite_id or "present" not in cell["roles"]:
                continue

            def right(run):
                if "present" in run["roles"]:
                    row = run["roles"]["present"]["groups"][group]
                    return row["projects_exact"] / row["projects"]

            value = spread(cell["runs"], right)[0]
            if value is not None:
                name, _, how = cell["label"].partition(", ")
                rows.append((value, f"{name} ({how})" if how else name))
        if not rows:
            continue
        rows.sort(key=lambda row: -row[0])
        best = rows[0][0]
        if not best:
            found.append(f"At {size_label(group)}, no scanner gets a repository entirely right.")
            continue
        leaders = [name for value, name in rows if value == best]
        rest = [row for row in rows if row[0] < best]
        text = (f"At {size_label(group)}, {series(leaders)} {'gets' if len(leaders) == 1 else 'get'} "
                f"{count(best * total)} of {total} repositories entirely right.")
        if rest and not rest[0][0]:
            text += f" {rest[0][1]} gets none." if len(rest) == 1 else " No other scanner gets one."
        elif rest:
            text += f" {rest[0][1]} is next with {count(rest[0][0] * total)}."
        found.append(text)
    return " ".join(found)


def effort_table(summary, anchor=lambda key, title: "", labels=False):
    """Wall time and tool reports. A request percentile belongs to one invocation."""
    suites, rows = summary["suites"], []
    grouped = any("groups" in suite for suite in suites.values())
    records = [run for cell in summary["cells"].values() for run in cell["runs"]]
    if grouped and not records:
        return ""
    timings = [
        (key, title) for key, title in (("seconds_median", "Median request"), ("seconds_p95", "95th percentile request"))
        if (grouped or summary.get("request_times")) and any(reported(run).get(key) is not None for run in records)
    ]
    priced = any("price_usd_per_million" in (run["scanner"] or {}) for run in records)
    has_cost = not grouped or any("cost_usd" in reported(run) for run in records)
    has_tokens = not grouped or any(key.endswith("tokens") for run in records for key in reported(run))

    def repeated(cell):
        return len(cell["runs"]) > len({run.get("seed") for run in cell["runs"]})

    has_repeats = not grouped or any(repeated(cell) for cell in summary["cells"].values())

    def tokens_of(run):
        numbers = [value for key, value in reported(run).items() if key.endswith("tokens") and isinstance(value, (int, float))]
        return sum(numbers) if numbers else None

    head = ["Scanner", "Where it computes"]
    head += ["Wall time per run"] if grouped else ["Applications scanned", "Time per 1,000 applications"]
    head += [title for _, title in timings]
    if has_tokens:
        head.append("Tokens per run" if grouped else "Tokens per application")
    if has_cost:
        head.append("Cost per run" if grouped else "Cost per 1,000 applications")
    if has_repeats:
        head.append("Answers that changed between repeats")

    def entry(title, value):
        blank = ' class="none"' if labels and value == "–" else ""
        return f"<td{blank}{label_of(title, labels)}>{value}</td>"

    for name in summary["scanners"]:
        cells = [cell for cell in summary["cells"].values() if cell["scanner"] == name and cell["runs"]]
        if not cells:
            continue

        def rate(measure, scale=1):
            """Whole runs for repositories, per application on the application page."""
            pairs = [(suites[cell["suite"]]["cases"], spread(cell["runs"], measure)[0]) for cell in cells]
            known = [(n, value) for n, value in pairs if value is not None]
            if not known:
                return None
            total = sum(value for _, value in known)
            return total if grouped else scale * total / sum(n for n, _ in known)

        # A run that reused saved answers after an interruption says nothing about time.
        seconds = rate(lambda run: run["seconds"] if not reported(run).get("cached") else None, 1000)
        values = [escape(cells[0]["label"]), escape(cells[0].get("compute") or "–")]
        if not grouped:
            values.append(f'{sum(suites[cell["suite"]]["cases"] for cell in cells):,}')
        values.append(duration(seconds) if seconds else "–")
        for key, _ in timings:
            value = mean([spread(cell["runs"], lambda run: reported(run).get(key))[0] for cell in cells])
            values.append(seconds_label(value) if value is not None else "–")
        if has_tokens:
            tokens = rate(tokens_of)
            values.append(f"{tokens:,.0f}" if tokens is not None else "–")
        if has_cost:
            cost = rate(lambda run: None if reported(run).get("unpriced") else reported(run).get("cost_usd"), 1000)
            values.append(f"${cost:,.2f}" if cost is not None else "–")
        if has_repeats:
            # Only two runs of one seed can disagree.
            moved = sum(sum(cell["moved"].values()) for cell in cells)
            values.append(f"{moved:,}" if any(repeated(cell) for cell in cells) else "–")
        rows.append("<tr>" + "".join(entry(title, value) for title, value in zip(head, values)) + "</tr>")
    notes = ["Means over completed runs. Time is on the wall clock, shared with the other scanners."]
    if timings:
        notes.append("Request times average each run’s reported percentiles.")
    if has_cost:
        if grouped or priced or timings:
            notes.append("Cost is reported by the client or calculated from token counts and the plan’s prices.")
        else:
            notes.append("Cost is what the model client reports for its requests. A model that runs on this machine has no such price: "
                         "its cost is the machine for the time shown.")
    if has_repeats:
        unit = "a case" if grouped else "an application"
        notes.append(f"An answer changed when a scanner claimed an algorithm for {unit} in some repeats of one seed and not in others.")
    return (
        f'<div class="card"{anchor("run", "Run details")}><h2>What one run takes</h2><div class="scroll"><table class="numbers">'
        + "<tr>" + "".join(f"<th>{title}</th>" for title in head) + "</tr>"
        + "".join(rows) + '</table></div><p class="quiet">' + " ".join(notes) + "</p></div>"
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


def facts(summary):
    """How much was measured, for the line above a title."""
    suites, cells = summary["suites"], summary["cells"]
    seeds = all_seeds(summary)
    grouped = any("groups" in suite for suite in suites.values())
    total = sum(sum(suite["cases_by_seed"].values()) if "groups" in suite else suite["cases"] * len(suite.get("seeds", [0]))
                for suite in suites.values())
    done = sum(cell["completed"] for cell in cells.values())
    # A scanner that never completed a run is named further down, and measured nothing.
    ran = len({cell["scanner"] for cell in cells.values() if cell["runs"]})
    found = [f"{len(suites)} suites"] if len(suites) > 1 else []
    unit = "components" if all("groups" in suite for suite in suites.values()) else "cases" if grouped else "applications"
    found += [f"{total:,} {unit}"]
    if len(seeds) > 1:
        every = all(sorted(suite.get("seeds", [suite["seed"]])) == seeds for suite in suites.values())
        found.append(f"{len(seeds)} seeds, each a new draw of every suite" if every else f"{len(seeds)} seeds")
    return found + [f"{ran} scanners", f"{done:,} scored runs"]


def page(summary, home=None, *, plan=None, entry=None):
    """Standalone reports keep their original layout. Site pages add links from the plan."""
    suites, cells = summary["suites"], summary["cells"]
    order, seeds = summary["scanners"], all_seeds(summary)
    grouped = any("groups" in suite for suite in suites.values())
    style = STYLE + REPOSITORY_STYLE if grouped else STYLE
    style += HOME_STYLE if home else ""
    brand = f'<a class="brand" href="{escape(home)}">CBOM Bench</a>' if home else '<div class="brand">CBOM Bench</div>'
    header = (f'<nav>{brand}<div id="theme" role="group" aria-label="Color theme">'
              '<button value="light">Light</button><button value="dark">Dark</button></div></nav>')
    title = "CBOM Bench scanner comparison"
    heading = ("How does scanner accuracy change with repository size and dependency depth?" if grouped else
               "Which scanner knows what cryptography an application really uses?")
    top = end = script = ""
    jumps = []

    def anchor(key, label):
        if not plan:
            return ""
        jumps.append(f'<a href="#{escape(key)}">{escape(label)}</a>')
        return f' id="{escape(key)}"'

    if plan:
        from .casebook import TOUR
        style += navigation.STYLE
        header = navigation.header(plan, entry["name"])
        heading = escape(entry["title"])
        title = heading + " · CBOM Bench"
        top = ' id="top"'
        end = navigation.end(plan, entry["name"])
        script = navigation.SCRIPT
    out = [
        f'<!doctype html><html lang="en"{top}><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{title}</title><style>{style}</style>{header}<main><header>",
        f'<p class="meta">{" · ".join(facts(summary))}</p>',
        f'<h1>{heading}</h1>',
    ]
    if grouped:
        out.append('<p class="purpose">Each scanner identifies algorithms in the application and its dependencies. '
                   'A repository is entirely right only when every component is right.'
                   + (f' {escape(entry["about"])}' if entry and entry.get("about") else "") + "</p>")
        if plan and (finding := repository_verdict(summary)):
            out.append(f'<p class="verdict">{escape(finding)}</p>')
    else:
        out.extend([
            '<p class="purpose">Small multi-file applications with real calls, dead code, names that travel through '
            "configuration and look-alikes that are not cryptography.</p>",
            f'<p class="verdict">{escape(verdict(summary))}</p>',
        ])
    jump_position = len(out)
    out.append('</header><section class="stack">')
    if grouped:
        if len(seeds) > 1 or any(cell["completed"] > 1 for cell in cells.values()):
            out.append('<p class="read">Bars show the mean across seeds, averaging repeats within each seed. '
                       'Ranges span individual runs. Positive counts include each seed once.'
                       + (seed_note(seeds) if plan else "") + "</p>")
        if plan:
            out.append('<p class="read">Precision is the share of claims that are right. Recall is the share of real algorithms found. '
                       'Scanners are listed by the balance of the two (F1), best first.</p>')
    else:
        # One overall picture first: applications answered exactly, all suites together.
        out.append(f'<div class="card"{anchor("accuracy", "Accuracy")}><h2>Applications answered exactly</h2>'
                   '<p class="quiet">No algorithm missed and none added, over every suite a scanner completed.</p>')
        for role in apps.ROLES:
            title, meaning = ROLE_TITLES[role]
            rows = overall(summary, role)
            out.append(f"<h3>{title}<small>{meaning}</small></h3>")
            out.append(overall_bars(rows))
            silent = [row["label"] for row in rows if row["value"] is None and row["ran"]]
            idle = [row["label"] for row in rows if not row["ran"]]
            absent = [absence(silent, "makes no claim about this", "make no claim about this", "No claim about this from"),
                      absence(idle, "has no completed run yet", "have no completed run yet", "No completed run yet")]
            if any(absent):
                out.append(f'<p class="quiet">{" ".join(filter(None, absent))}</p>')
        out.append("</div>")
        out.append(effort_table(summary, anchor, bool(plan)))
        out.append('<p class="read">In each suite below, twins are two applications that differ by one small edit. '
                   "A pair counts when both answers are right, which shows the scanner saw the edit and did not guess. "
                   + ("A figure is the mean over seeds of each seed's mean. " if len(seeds) > 1 else "")
                   + "The small figures under a share, and the black line on its bar, span the lowest and highest run."
                   + (seed_note(seeds) if plan else "") + "</p>")

    for suite_id, suite in suites.items():
        mine = [cells[f"{suite_id}/{name}"] for name in order if f"{suite_id}/{name}" in cells]
        package = apps
        size = f'{suite["cases"]:,} applications'
        if "groups" in suite:
            package = load_suite(suite_id)
            size = f'{sum(suite["projects"].values()):,} repositories'
        attr = ""
        if plan and "groups" not in suite:
            attr = anchor(suite_id, TOUR[suite_id][0] if suite_id in TOUR else suite["title"])
        out.append(f'<div class="card"{attr}><h2>{escape(suite["title"])}</h2><p class="meta">{suite_id} · {size} in '
                   f'{suite["pairs"]:,} twin pairs · {seed_list(suite.get("seeds", [suite["seed"]]))}</p>')
        if plan and plan.get("casebook") and suite_id in TOUR:
            out.append(f'<a class="suite-link" href="cases.html#{suite_id}">Explore the cases, scanner by scanner →</a>')
        if "groups" in suite and any(cell["runs"] for cell in mine):
            out.append(repository_charts(suite, [cell for cell in mine if cell["runs"]], anchor))
            out.append(f'</div><div class="card"{anchor("components", "Components and twins")}><h2>Components and twin repositories</h2>'
                       '<p class="quiet">Exact counts components with no misses or extra claims. '
                       'Twin repositories differ by one edit. Both must be entirely right to pass.</p>')
        for role in apps.ROLES:
            scored = [cell for cell in mine if exact(cell, role, suite["cases"])[0] is not None]
            if scored:
                out.append(f"<h3>{ROLE_TITLES[role][0]}</h3>{suite_table(scored, role, suite, package, bool(plan))}")
        idle = [cell["label"] for cell in mine if not cell["runs"]]
        if idle:
            out.append(f'<p class="quiet">{absence(idle, "has no completed run yet", "have no completed run yet", "No completed run yet")}</p>')
        out.append("</div>")
    if grouped:
        out.append(effort_table(summary, anchor, bool(plan)))
    if jumps:
        out.insert(jump_position, '<div class="jump" role="navigation" aria-label="On this page">Jump to ' + "".join(jumps) + '</div>')
    out.append(f"</section>{end}<footer>Decisions the benchmark cannot verify, such as the hash inside a key derivation "
               f"that the code never names, are left out of every figure. {machine_list(summary)}.</footer></main>"
               f"<script>{SCRIPT}{script}</script></html>")
    return "".join(out)
