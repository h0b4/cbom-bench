"""A comparison of many scanners on frozen suites that survives interruption.

A campaign is a directory. ``campaign.json`` holds the plan: suites with
their seeds, scanners with their adapters and options, and a number of
repeats. Every suite is generated and verified once and then frozen: the
plan records the digest of its manifest, and every later step checks the
source bytes against that manifest before it trusts it.

The work is a grid of cells, one per suite, scanner and repeat. A cell is an
ordinary attempt directory with its record, raw output, claims and score. A
cell counts only when its record says completed and its claims and score
match the recorded digests. Running again does only the missing cells. A cell
that failed or was cut short is moved aside, kept, and tried again.

Cells run breadth first, one repeat of everything before the next repeat, so
an interrupted campaign still compares every scanner on the same footing.

Repeats of one frozen suite show how much a scanner's own answers vary. They
say nothing about another draw of applications. For that, a second campaign
freezes the same suites at another seed, and ``combine`` puts the campaigns
on one page.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from . import apps, suites
from .generate import generate
from .inputs import source_files
from .verify import require, verified_manifest
from .workflow import execute, load_adapter, reported

PLAN = "campaign.json"
NAME = r"[a-z0-9][a-z0-9.-]{0,39}"


def write(path, value):
    """Replace a JSON file in one step, so a crash never leaves half of it."""
    partial = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    partial.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    partial.replace(path)


def read(directory):
    file = Path(directory) / PLAN
    require(file.is_file(), f"no campaign in {directory}")
    return json.loads(file.read_text())


def check(plan):
    import re

    require(isinstance(plan, dict) and {"repeats", "suites", "scanners"} <= set(plan), "invalid plan")
    require(isinstance(plan["repeats"], int) and 1 <= plan["repeats"] <= 99, "repeats must be 1 to 99")
    require(plan["suites"] and plan["scanners"], "a campaign needs a suite and a scanner")
    for suite in plan["suites"]:
        require(suites.load(suite.get("id")) is not None, f"unknown suite {suite.get('id')}")
        require(isinstance(suite.get("seed"), int), "every suite needs a seed")
    ids = [suite["id"] for suite in plan["suites"]]
    require(len(set(ids)) == len(ids), "suite ids must differ")
    names = [scanner.get("name") for scanner in plan["scanners"]]
    require(len(set(names)) == len(names), "scanner names must differ")
    for scanner in plan["scanners"]:
        require(re.fullmatch(NAME, str(scanner.get("name"))) is not None, f"invalid scanner name {scanner.get('name')}")
        require(isinstance(scanner.get("adapter"), str), "every scanner needs an adapter module")
        require(isinstance(scanner.get("options", {}), dict), "scanner options must be a table")
        require(isinstance(scanner.get("compute", ""), str), "compute is a short text: where the scanner's work is done")
    return plan


def tree_digest(files):
    lines = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items()))
    return hashlib.sha256(lines.encode()).hexdigest()


def freeze(directory, suite):
    """Generate, cut to size, verify and record one suite. Skip one already frozen."""
    root = Path(directory) / "suites" / suite["id"]
    if suite.get("manifest"):
        return suite
    if root.exists():
        shutil.rmtree(root)
    root.parent.mkdir(parents=True, exist_ok=True)
    generate(root, suite["seed"], suite["id"], limit=suite.get("limit") or None)
    manifest = verified_manifest(root)
    return {
        **suite,
        "cases": len(manifest["cases"]),
        "manifest": hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest(),
        "sources": tree_digest(source_files(root / "sources")),
    }


def init(directory, plan):
    """Create a campaign, or add scanners and repeats to one. Frozen suites never change."""
    directory = Path(directory)
    plan = check(plan)
    if (directory / PLAN).is_file():
        old = read(directory)
        frozen = {suite["id"]: suite for suite in old["suites"]}
        for suite in plan["suites"]:
            before = frozen.get(suite["id"])
            if before:
                require(
                    all(before.get(key) == suite.get(key) for key in ("seed", "limit")),
                    f"{suite['id']} is frozen with another seed or size",
                )
                suite.update(before)
        require(set(frozen) <= {suite["id"] for suite in plan["suites"]}, "a frozen suite cannot be dropped")
        known = {scanner["name"]: scanner for scanner in old["scanners"]}
        for scanner in plan["scanners"]:
            before = known.get(scanner["name"])
            require(
                before is None
                or (before["adapter"], before.get("options", {})) == (scanner["adapter"], scanner.get("options", {})),
                f"scanner {scanner['name']} already ran with other settings. Give the new settings a new name",
            )
        require(set(known) <= {scanner["name"] for scanner in plan["scanners"]}, "a scanner cannot be dropped")
        require(plan["repeats"] >= old["repeats"], "repeats can only grow")
    directory.mkdir(parents=True, exist_ok=True)
    for index, suite in enumerate(plan["suites"]):
        plan["suites"][index] = freeze(directory, suite)
        write(directory / PLAN, plan)
    for scanner in plan["scanners"]:
        load_adapter(scanner["adapter"])
    write(directory / PLAN, plan)
    return plan


def trusted(directory, suite):
    """The manifest verified at freeze time, after checking nothing moved since."""
    root = Path(directory) / "suites" / suite["id"]
    data = (root / "manifest.json").read_bytes()
    require(hashlib.sha256(data).hexdigest() == suite.get("manifest"), f"{suite['id']} manifest changed since it was verified")
    require(tree_digest(source_files(root / "sources")) == suite["sources"], f"{suite['id']} sources changed since they were verified")
    return root, json.loads(data)


def applies(scanner, suite):
    return suite["id"] in scanner.get("suites", [suite["id"]])


def cells(plan):
    """Breadth first: every scanner and suite once before any of them twice."""
    for repeat in range(1, plan["repeats"] + 1):
        for scanner in plan["scanners"]:
            for suite in plan["suites"]:
                if applies(scanner, suite):
                    yield suite["id"], scanner["name"], repeat


def place(directory, suite, scanner, repeat):
    return Path(directory) / "cells" / suite / scanner / f"repeat-{repeat:02d}"


def outcome(cell):
    """completed, failed, or pending for a cell that never started or never finished."""
    try:
        record = json.loads((cell / "attempt.json").read_text())
        result = record.get("outcome") if isinstance(record, dict) else None
        if result != "completed":
            return "failed" if result == "failed" else "pending"
        for name in ("claims.json", "score.json"):
            if hashlib.sha256((cell / name).read_bytes()).hexdigest() != record["artifacts"][name]:
                return "pending"
    except (FileNotFoundError, IsADirectoryError, ValueError, KeyError, TypeError):
        return "pending"
    return "completed"


class Busy(Exception):
    """Another process is working on this cell."""


BUSY = 75


def claim(lock):
    """Take a cell for this process. A lock whose owner is gone is taken over."""
    for _ in range(2):
        try:
            handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                os.kill(int(lock.read_text()), 0)
                return False
            except (ValueError, ProcessLookupError, FileNotFoundError):
                lock.unlink(missing_ok=True)
            except PermissionError:
                return False
        else:
            with os.fdopen(handle, "w") as file:
                file.write(str(os.getpid()))
            return True
    return False


def run_cell(directory, suite_id, scanner_name, repeat):
    directory = Path(directory)
    cell = place(directory, suite_id, scanner_name, repeat)
    cell.parent.mkdir(parents=True, exist_ok=True)
    lock = cell.parent / f".{cell.name}.lock"
    if not claim(lock):
        raise Busy(f"{cell} is being run by another process")
    try:
        return own_cell(directory, suite_id, scanner_name, repeat)
    finally:
        lock.unlink(missing_ok=True)


def own_cell(directory, suite_id, scanner_name, repeat):
    """One cell in this process. A leftover from an earlier try is kept beside it."""
    directory = Path(directory)
    plan = read(directory)
    suite = next(item for item in plan["suites"] if item["id"] == suite_id)
    scanner = next(item for item in plan["scanners"] if item["name"] == scanner_name)
    cell = place(directory, suite_id, scanner_name, repeat)
    if outcome(cell) == "completed":
        return "completed"
    if cell.exists():
        aside = cell.parent / "failed"
        aside.mkdir(exist_ok=True)
        number = 1
        while (aside / f"{cell.name}-try-{number:02d}").exists():
            number += 1
        cell.rename(aside / f"{cell.name}-try-{number:02d}")
    root, manifest = trusted(directory, suite)
    module = load_adapter(scanner["adapter"])
    shared = directory / "cache" / scanner_name
    shared.mkdir(parents=True, exist_ok=True)
    execute(
        root, suite_id, module, dict(scanner.get("options", {})), cell, scanner.get("label", scanner_name),
        repeat, plan["repeats"], manifest=manifest, extra={"cache": shared, "repeat": repeat},
    )
    return "completed"


def say(line):
    print(line, flush=True)


def run(directory, jobs=4, only=(), upto=None, retries=1, stream=say, suites_only=()):
    """Do every cell that is not done. Return how many completed and failed now."""
    directory = Path(directory)
    plan = read(directory)
    for suite in plan["suites"]:
        trusted(directory, suite)
    limits = {
        scanner["name"]: threading.Semaphore(int(scanner.get("parallel", 1))) for scanner in plan["scanners"]
    }
    todo = [
        cell for cell in cells(plan)
        if (not only or cell[1] in only) and (upto is None or cell[2] <= upto)
        and (not suites_only or cell[0] in suites_only)
        and outcome(place(directory, *cell)) != "completed"
    ]
    environment = {**os.environ, **{key: str(value) for key, value in plan.get("env", {}).items()}}
    done, failed, stopped = [], [], set()
    lock = threading.Lock()

    def work(cell):
        suite, scanner, repeat = cell
        with limits[scanner]:
            for _ in range(1 + retries):
                if scanner in stopped:
                    return
                result = subprocess.run(
                    [sys.executable, "-m", "cbom_bench", "campaign", "cell", str(directory), suite, scanner, str(repeat)],
                    capture_output=True, text=True, env=environment,
                )
                if result.returncode == BUSY:
                    with lock:
                        stream(f"busy    {scanner:<22} {suite:<22} repeat {repeat:02d}   another run has it")
                    return
                if result.returncode == 0 and outcome(place(directory, *cell)) == "completed":
                    with lock:
                        done.append(cell)
                        stream(f"done    {scanner:<22} {suite:<22} repeat {repeat:02d}   ({len(done)}/{len(todo)})")
                    return
            error = (result.stderr.strip().splitlines() or ["no message"])[-1][:300]
            with lock:
                failed.append((cell, error))
                # A scanner that fails twice in a row on one cell stops here. The rest go on.
                stopped.add(scanner)
                stream(f"FAILED  {scanner:<22} {suite:<22} repeat {repeat:02d}   {error}")

    stream(f"{len(todo)} cells to do")
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as executor:
        list(executor.map(work, todo))
    stream(f"{len(done)} completed, {len(failed)} failed, {len(todo) - len(done) - len(failed)} not attempted")
    return done, failed


def status(directory):
    directory = Path(directory)
    plan = read(directory)
    table = {}
    for suite, scanner, repeat in cells(plan):
        row = table.setdefault(scanner, {}).setdefault(suite, {"completed": 0, "failed": 0, "pending": 0})
        row[outcome(place(directory, suite, scanner, repeat))] += 1
    return {"repeats": plan["repeats"], "suites": {suite["id"]: suite.get("cases") for suite in plan["suites"]}, "scanners": table}


def f1(precision, recall):
    if precision is None or recall is None or precision + recall == 0:
        return None
    return 2 * precision * recall / (precision + recall)


def told(scanner, cell, record):
    """The scanner's identity with what its tool reported, read again from the kept raw output.

    The raw output is part of the attempt, so an adapter that learns to report
    more, such as the requests a tool made, says it for earlier attempts too.
    """
    identity = record["scanner"]
    module = load_adapter(scanner["adapter"])
    if isinstance(identity, dict) and hasattr(module, "reported"):
        try:
            projects = json.loads(json.dumps(record.get("projects") or {}))
            return {**identity, "reported": reported(module, cell / "raw", projects)}
        except (OSError, ValueError, KeyError, TypeError):
            pass
    return identity


def elapsed(record):
    """Seconds on the wall clock from the start of an attempt to its end."""
    started, finished = (datetime.fromisoformat(record[key]) for key in ("started", "finished"))
    return (finished - started).total_seconds()


def spent(project):
    """Seconds one repository took: on the wall clock, or as the tool recorded them for an answer it replayed.

    None when the answer came from the cache and no time was kept with it.
    """
    told = project.get("reported") or {}
    if not told.get("cached"):
        return project["seconds"]
    seconds = told.get("seconds")
    return seconds if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) else None


def summarize(directory):
    """Every completed cell's numbers, and how many of each scanner's scored answers moved between repeats."""
    from statistics import mean, median

    def effort(projects):
        """Wall times and reported amounts per repository, grouped by file count."""
        sizes, result = {}, {}
        for project in projects.values():
            sizes.setdefault(f"{project['files']} files", []).append(project)
        for label, rows in sizes.items():
            reports = [row.get("reported") or {} for row in rows]
            seconds = [spent(row) for row in rows]
            group = {"projects": len(rows)}
            if None in seconds:
                # An answer replayed from the cache, with nothing to say how long it once took.
                group["cached"] = True
                seconds = [row["seconds"] for row in rows]
            group.update(seconds=sum(seconds), seconds_median=median(seconds))
            for key in ("cost_usd", "input_tokens", "output_tokens"):
                # A missing price is not a free repository.
                if key == "cost_usd" and any(report.get("unpriced") for report in reports):
                    continue
                if all(report.get(key) is not None for report in reports):
                    group[key] = mean(report[key] for report in reports)
            result[label] = group
        return result

    directory = Path(directory)
    plan = read(directory)
    result = {"repeats": plan["repeats"], "suites": {}, "scanners": [scanner["name"] for scanner in plan["scanners"]], "cells": {}}
    machines = {}
    for suite in plan["suites"]:
        root, manifest = trusted(directory, suite)
        package = suites.load(suite["id"])
        traits = {}
        for case in manifest["cases"].values():
            for labels in case["traits"].values():
                for label in labels:
                    traits[label] = traits.get(label, 0) + 1
        result["suites"][suite["id"]] = {
            "title": package.TITLE, "cases": len(manifest["cases"]), "seed": suite["seed"], "seeds": [suite["seed"]],
            "pairs": len(manifest["cases"]) // 2, "traits": traits,
        }
        groups = getattr(package, "GROUPS", ())
        if groups:
            info = result["suites"][suite["id"]]
            cases = manifest["cases"].values()
            projects = {label: len({case["index"] for case in cases if case["group"] == label}) for label in groups}
            info["groups"] = [label for label in groups if projects[label]]
            info["projects"] = projects
            info["pairs"] = len({case["pair"] for case in cases})
            info["cases_by_seed"] = {str(suite["seed"]): len(cases)}
        for scanner in plan["scanners"]:
            if not applies(scanner, suite):
                continue
            runs, votes, planned = [], {}, 0
            for repeat in range(1, plan["repeats"] + 1):
                cell = place(directory, suite["id"], scanner["name"], repeat)
                planned += 1
                if outcome(cell) != "completed":
                    continue
                score = json.loads((cell / "score.json").read_text())
                record = json.loads((cell / "attempt.json").read_text())
                claims = json.loads((cell / "claims.json").read_text())
                # A newer adapter can recover request times from historical logs.
                # Only enable the new columns when an attempt recorded them itself.
                original = (record.get("scanner") or {}).get("reported") or {}
                if any(original.get(key) is not None for key in ("seconds_median", "seconds_p95")):
                    result["request_times"] = True
                row = {"repeat": repeat, "seed": suite["seed"], "started": record["started"], "finished": record["finished"],
                       "seconds": elapsed(record), "scanner": told(scanner, cell, record), "roles": {}}
                if groups:
                    row["effort"] = effort(record.get("projects", {}))
                machine = json.dumps(
                    {key: value for key, value in record["environment"].items() if key not in ("load", "gpu_load", "python")},
                    sort_keys=True,
                )
                machines[machine] = machines.get(machine, 0) + 1
                for role, numbers in score["roles"].items():
                    row["roles"][role] = {
                        **{key: numbers[key] for key in ("tp", "fp", "fn", "tn", "precision", "recall", "exact_files", "pairs_correct", "pairs_total")},
                        "f1": f1(numbers["precision"], numbers["recall"]),
                        "traits": numbers["traits"],
                    }
                    if groups:
                        row["roles"][role]["groups"] = numbers["groups"]
                    for project, claim in claims["files"].items():
                        unknown = manifest["cases"][project].get("unknown", {}).get(role, ())
                        for algorithm in set(claim[role]) - set(unknown):
                            key = (role, project, algorithm)
                            votes[key] = votes.get(key, 0) + 1
                runs.append(row)
            roles = sorted({role for row in runs for role in row["roles"]})
            moved = {
                role: sum(1 for key, count in votes.items() if key[0] == role and count != len(runs)) for role in roles
            }
            result["cells"][f"{suite['id']}/{scanner['name']}"] = {
                "suite": suite["id"], "scanner": scanner["name"], "label": scanner.get("label", scanner["name"]),
                "kind": scanner.get("kind", "tool"), "compute": scanner.get("compute", ""),
                "planned": planned, "completed": len(runs),
                "roles": roles, "moved": moved, "runs": runs,
            }
    result["machines"] = [{**json.loads(machine), "runs": count} for machine, count in sorted(machines.items())]
    return result


def combine(summaries):
    """One summary of campaigns that froze the same suites at different seeds.

    Runs are kept apart by seed. An answer counts as changed only between
    repeats of one seed, where the input was the same.
    """
    result = json.loads(json.dumps(summaries[0]))
    machines = {json.dumps({k: v for k, v in machine.items() if k != "runs"}, sort_keys=True): machine["runs"]
                for machine in result.get("machines", [])}
    for other in summaries[1:]:
        if other.get("request_times"):
            result["request_times"] = True
        for suite_id, suite in other["suites"].items():
            mine = result["suites"].get(suite_id)
            require(mine is not None and set(other["suites"]) == set(result["suites"]), "campaigns to combine must hold the same suites")
            # Equal numbers of repositories can contain different numbers of components.
            if "groups" in mine:
                require(mine["projects"] == suite.get("projects"), f"{suite_id} has another size in one of the campaigns")
                mine["cases_by_seed"].update(suite["cases_by_seed"])
                for trait, count in suite["traits"].items():
                    mine["traits"][trait] = mine["traits"].get(trait, 0) + count
            else:
                require(mine["cases"] == suite["cases"], f"{suite_id} has another size in one of the campaigns")
            require(not set(mine["seeds"]) & set(suite["seeds"]), f"{suite_id} is frozen at seed {suite['seed']} in two campaigns")
            mine["seeds"] = sorted(mine["seeds"] + suite["seeds"])
        result["scanners"] += [name for name in other["scanners"] if name not in result["scanners"]]
        for key, cell in other["cells"].items():
            mine = result["cells"].get(key)
            if mine is None:
                result["cells"][key] = json.loads(json.dumps(cell))
                continue
            require(mine["label"] == cell["label"], f"scanner {cell['scanner']} has another label in one of the campaigns")
            mine["runs"] += cell["runs"]
            mine["planned"] += cell["planned"]
            mine["completed"] += cell["completed"]
            mine["roles"] = sorted(set(mine["roles"]) | set(cell["roles"]))
            mine["moved"] = {role: mine["moved"].get(role, 0) + cell["moved"].get(role, 0) for role in mine["roles"]}
        for machine in other.get("machines", []):
            key = json.dumps({k: v for k, v in machine.items() if k != "runs"}, sort_keys=True)
            machines[key] = machines.get(key, 0) + machine["runs"]
    result["machines"] = [{**json.loads(machine), "runs": count} for machine, count in sorted(machines.items())]
    return result


def main(args):
    """The ``campaign`` command."""
    if args.step == "init":
        plan = init(args.path, json.loads(Path(args.plan).read_text()))
        print(json.dumps({"suites": {s["id"]: s["cases"] for s in plan["suites"]}, "scanners": len(plan["scanners"]), "repeats": plan["repeats"]}, indent=2))
    elif args.step == "cell":
        try:
            run_cell(args.path, args.suite, args.scanner, args.repeat)
        except Busy:
            sys.exit(BUSY)
    elif args.step == "run":
        _, failed = run(
            args.path, args.jobs, tuple(args.scanner or ()), args.upto, args.retries,
            suites_only=tuple(args.only_suite or ()),
        )
        if failed:
            raise ValueError(f"{len(failed)} cells failed. Run again to retry them")
    elif args.step == "status":
        print(json.dumps(status(args.path), indent=2))
    elif args.step == "summary":
        summary = summarize(args.path)
        write(Path(args.path) / "summary.json", summary)
        print(Path(args.path) / "summary.json")
    elif args.step == "frontier":
        from .frontier import frontier, text

        plan = read(args.path)
        for suite in plan["suites"]:
            if not args.only_suite or suite["id"] in args.only_suite:
                print(text(frontier([args.path, *(args.also or ())], suite["id"])))
    elif args.step == "site":
        from .site import build

        for written in build(args.path, json.loads(Path(args.plan).read_text())):
            print(written)
    elif args.step == "report":
        from .league import page

        summary = summarize(args.path)
        write(Path(args.path) / "summary.json", summary)
        if args.also:
            summary = combine([summary, *(summarize(path) for path in args.also)])
        output = Path(args.output or Path(args.path) / "comparison.html")
        output.write_text(page(summary))
        print(output)
