"""Which scanner is the cheapest that is not measurably worse than the best?

The unit is a repository, or a project in a suite without components: right
for a role when every one of its cases is. Two scanners are compared on the
repositories both completed, at the same seed, by the repositories only one of
them got right. With ``a`` such for the first scanner and ``b`` for the second,
the exact two-sided sign test gives the chance of a split at least this uneven
if the two were equally good.

A scanner is *level* with the best when that chance is at least ``ALPHA``.
That is weak evidence on few repositories, so the table always shows the two
counts. The pick is the level scanner with the lowest known cost per
repository, and the fastest among those without a cost. A cost that no
scanner reported is not zero and is never compared.

Only the first completed repeat of each scanner is read: one answer per
repository, the same for every scanner.
"""

import json
from math import comb
from pathlib import Path
from statistics import median

from .campaign import applies, outcome, place, read, spent, trusted

ALPHA = 0.05


def sign_test(a, b):
    """The exact two-sided chance of a split as uneven as ``a`` against ``b``."""
    n = a + b
    if n == 0:
        return 1.0
    tail = sum(comb(n, k) for k in range(min(a, b) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def collect(directories, suite_id):
    """Every scanner's first completed run of one suite, by repository."""
    found = {}
    for directory in map(Path, directories):
        plan = read(directory)
        suite = next((item for item in plan["suites"] if item["id"] == suite_id), None)
        if suite is None:
            continue
        _, manifest = trusted(directory, suite)
        owner = {case: (suite["seed"], case.partition("/")[0]) for case in manifest["cases"]}
        for scanner in plan["scanners"]:
            if not applies(scanner, suite) or scanner["name"] in found:
                continue
            for repeat in range(1, plan["repeats"] + 1):
                cell = place(directory, suite_id, scanner["name"], repeat)
                if outcome(cell) != "completed":
                    continue
                score = json.loads((cell / "score.json").read_text())
                record = json.loads((cell / "attempt.json").read_text())
                roles = {}
                for role, numbers in score["roles"].items():
                    wrong = {owner[failure["path"]] for failure in numbers["failures"]}
                    roles[role] = {unit: unit not in wrong for unit in set(owner.values())}
                effort = {
                    (suite["seed"], project): row for project, row in (record.get("projects") or {}).items()
                }
                found[scanner["name"]] = {
                    "label": scanner.get("label", scanner["name"]), "campaign": str(directory),
                    "roles": roles, "effort": effort,
                }
                break
    return found


def frontier(directories, suite_id):
    """One table per role: every scanner against the best, on the repositories both completed."""
    scanners = collect(directories, suite_id)
    result = {"suite": suite_id, "alpha": ALPHA, "roles": {}}
    for role in sorted({role for scanner in scanners.values() for role in scanner["roles"]}):
        field = {name: scanner for name, scanner in scanners.items() if role in scanner["roles"]}
        shared = set.intersection(*(set(scanner["roles"][role]) for scanner in field.values()))
        if not shared:
            continue
        right = {name: sum(scanner["roles"][role][unit] for unit in shared) for name, scanner in field.items()}
        best = max(field, key=lambda name: (right[name], name))
        rows = []
        for name, scanner in field.items():
            mine, top = scanner["roles"][role], field[best]["roles"][role]
            only_best = sum(top[unit] and not mine[unit] for unit in shared)
            only_this = sum(mine[unit] and not top[unit] for unit in shared)
            effort = [scanner["effort"][unit] for unit in shared if unit in scanner["effort"]]
            costs = [(row.get("reported") or {}).get("cost_usd") for row in effort]
            times = [spent(row) for row in effort]
            priced = bool(costs) and all(isinstance(cost, (int, float)) for cost in costs)
            rows.append({
                "scanner": name, "label": scanner["label"], "right": right[name],
                "only_best": only_best, "only_this": only_this,
                "chance": round(sign_test(only_best, only_this), 4),
                "level": sign_test(only_best, only_this) >= ALPHA,
                "seconds": round(median(times), 3) if times and None not in times else None,
                "cost_usd": round(sum(costs) / len(costs), 6) if priced else None,
            })
        level = [row for row in rows if row["level"]]
        priced = [row for row in level if row["cost_usd"] is not None]
        timed = [row for row in level if row["seconds"] is not None]
        result["roles"][role] = {
            "repositories": len(shared), "best": best,
            "cheapest": min(priced, key=lambda row: row["cost_usd"])["scanner"] if priced else None,
            "fastest": min(timed, key=lambda row: row["seconds"])["scanner"] if timed else None,
            "scanners": sorted(rows, key=lambda row: (-row["right"], row["scanner"])),
        }
    return result


def text(result):
    lines = []
    for role, table in result["roles"].items():
        lines.append(f"{result['suite']} · {role} · {table['repositories']} repositories that every scanner completed")
        lines.append(f"  {'scanner':<34}{'right':>7}{'best only':>11}{'this only':>11}{'chance':>8}{'s/repo':>9}{'$/repo':>10}")
        for row in table["scanners"]:
            mark = "best" if row["scanner"] == table["best"] else "level" if row["level"] else "worse"
            seconds = "-" if row["seconds"] is None else f"{row['seconds']:.2f}"
            cost = "-" if row["cost_usd"] is None else f"{row['cost_usd']:.4f}"
            lines.append(
                f"  {row['label'][:33]:<34}{row['right']:>7}{row['only_best']:>11}{row['only_this']:>11}"
                f"{row['chance']:>8.3f}{seconds:>9}{cost:>10}  {mark}"
            )
        lines.append(f"  cheapest level with the best: {table['cheapest'] or 'no scanner reported a cost'}"
                     f" · fastest: {table['fastest'] or '-'}")
        lines.append("")
    return "\n".join(lines)
