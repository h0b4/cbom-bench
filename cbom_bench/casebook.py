"""Every case of every suite, and what each scanner claimed about it.

A book is one suite at one seed: the sources, the verified answers and, for
each scanner, how many of its completed runs made each claim. The claims come
from the campaigns that the site plan names. A suite that no campaign holds is
generated afresh, scanned by the keyword baseline and joined by the attempts
that the plan lists for it:

    "casebook": {"attempts": {"Semgrep OSS": ["runs/scan/usage/semgrep"]},
                 "labels": {"runs/old": {"model": "Model, first version"}}}

Every run is scored again from its claims. The build stops when that differs
from the score saved with the run.
"""

import base64
import difflib
import gzip
import hashlib
import json
from collections import Counter, defaultdict
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ROLES, USAGE, apps, baseline, campaign, league, navigation, suites
from .adapters import scan
from .compare import errors
from .generate import generate
from .report import display
from .score import score_verified
from .verify import require, verified_manifest

SEED = 42

# Short names and questions for the navigation, in increasing scope.
TOUR = {
    USAGE: ("Hash calls", "Does the file call the hash or just name it?",
            "The verifier resolves imports and follows calls in the Python syntax tree. It checks the digest of abc against a known value."),
    ROLES: ("Changing calls", "What happens when the call changes but the comment stays?",
            "The verifier reads the call and the comment separately. A scanner has to report both roles."),
    "python-hash-semantics-v1": ("Calls, imports, text", "Can a single name play three different roles?",
            "The verifier separates calls, imported names and text. An unused import can be real even when no call runs."),
    "python-hash-crossfile-v1": ("Across files", "Who calls the hash and who provides it?",
            "The verifier follows the caller’s import to a sibling module. Select another file in the project to see how the answer moves."),
    "python-hash-libraries-v1": ("Two libraries", "Does changing the library change the answer?",
            "The verifier checks calls and comments against known digests across hashlib and PyCA."),
    "python-apps-v1": ("Python apps", "Which calls survive the trip across modules?",
            "A closed Python interpreter follows app.py through imports, arguments and configuration. It models four cryptographic libraries."),
    "javascript-apps-v1": ("Node.js apps", "What does index.js actually invoke?",
            "The verifier checks a restricted JavaScript dialect, then records calls to Node’s crypto API while index.js runs."),
    "java-apps-v1": ("Java apps", "Which algorithms reach the Java security API?",
            "The verifier checks a restricted Java dialect, then compiles and runs Main with the JCA constructors instrumented."),
    "python-apps-hard-v1": ("Computed choices", "Can one literal change which hash runs?",
            "The Python interpreter evaluates loops, encoded names and arithmetic. Compare the twins to see what a small edit changes."),
    "python-repo-v1": ("Repositories", "Which dependency owns the cryptography?",
            "The interpreter follows main.py through the locked dependencies. Each component gets its own score. Switch components to trace a repository."),
}


def twins(rows, pairs):
    """Show only the edited lines. Java twins use different package roots."""
    projects = defaultdict(dict)
    for row in rows:
        project = row["path"].partition("/")[0]
        for file, text in row["source"].items():
            if file.endswith(".java"):
                file = file.replace(project, "<project>")
                text = text.replace(project, "<project>")
            projects[row["index"]][file] = text
    for i, pair in enumerate(pairs):
        first, second = projects[2 * i], projects[2 * i + 1]
        changes = {}
        for file in sorted(first.keys() | second.keys()):
            if first.get(file) == second.get(file):
                continue
            a, b = first.get(file, "").splitlines(), second.get(file, "").splitlines()
            changes[file] = [
                [a[start:end], b[left:right]]
                for op, start, end, left, right in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
                if op != "equal"
            ]
        yield {"name": pair["name"], "changes": changes}


def answers(suite, root, manifest):
    """The sources and verified answers of one suite, before any scanner."""
    package = suites.load(suite)
    projects = getattr(package, "UNIT", "file") == "project"
    roles = package.ROLES if package else (("uses", "mentions") if suite == ROLES else ("uses",))
    sources = Path(root) / "sources"
    rows = []
    for path, case in manifest["cases"].items():
        if projects:
            directory = sources / path.partition("/")[0]
            code = {name: (directory / name).read_text() for name in sorted(case["files"])}
        else:
            code = {path: (sources / path).read_text()}
        rows.append({
            "path": path, "form": case["form"], "group": case["group"], "source": code,
            "verified": {role: case[role] for role in roles},
            **{key: case[key] for key in ("traits", "unknown", "index", "pair") if key in case},
        })
    rows.sort(key=lambda row: (row.get("index", 0), row["group"], row["form"], row["path"]))
    book = {"cases": rows, "roles": list(roles)}
    if projects:
        book["traits"] = getattr(package, "TRAIT_TITLES", apps.TRAIT_TITLES)
        book["twins"] = list(twins(rows, suites.part(suite, "verify").pairs(manifest["cases"])))
    if hasattr(package, "split"):
        for row in rows:
            row["ladder"] = package.place(row["index"])[1]
    return book


def exact_counts(metrics):
    """Exact cases by role, for the scores of every suite."""
    roles = metrics.get("roles") or {
        "uses": metrics.get("usage", metrics), **({"mentions": metrics["mentions"]} if "mentions" in metrics else {})
    }
    return {role: report["exact_files"] for role, report in roles.items()}


def saved_run(directory, manifest):
    """The claims of one completed attempt, whose saved score still follows from them."""
    claims, score = (json.loads((directory / name).read_text()) for name in ("claims.json", "score.json"))
    metrics = score_verified(manifest, claims)
    require(exact_counts(metrics) == exact_counts(score), f"{directory}: the saved score does not follow from the claims")
    return claims, metrics


def tally(manifest, runs):
    """What a scanner said about each case, over its runs: per role, the exact runs and the runs behind each claim."""
    result, roles = {path: {} for path in manifest["cases"]}, None
    for claims, metrics in runs:
        scored = list(exact_counts(metrics))
        require(roles in (None, scored), "the runs of one scanner claim different roles")
        roles = scored
        wrong = {(path, role) for path, role, *_ in errors(metrics)}
        files = claims if manifest["suite"] == USAGE else claims["files"]
        for path in manifest["cases"]:
            for role in roles:
                exact, found = result[path].setdefault(role, [0, Counter()])
                found.update(files[path][role])
                result[path][role][0] = exact + ((path, role) not in wrong)
    return roles, result


def join(book, label, manifest, runs):
    """Add one scanner. A case outside its manifest was never put to it, and says so with None."""
    require(label not in {scanner["label"] for scanner in book["scanners"]},
            f"two scanners are called {label!r} at one seed. Rename one under labels")
    roles, result = tally(manifest, runs)
    book["scanners"].append({"label": label, "runs": len(runs), "roles": roles, "cases": len(result)})
    for row in book["cases"]:
        row["claims"].append(result.get(row["path"]))


def opened(suite, root, manifest):
    book = {**answers(suite, root, manifest), "scanners": [], "failed": []}
    for row in book["cases"]:
        row["claims"] = []
    return book


def attempts(directory):
    """The attempt in a directory, or its numbered repeats."""
    directory = Path(directory)
    found = [directory] if (directory / "attempt.json").is_file() else sorted(directory.glob("repeat-*"))
    require(bool(found), f"no attempt in {directory}")
    return found


def fresh(suite, extra=(), *, limit=None):
    """A suite that no campaign holds. Only generated source reaches the baseline."""
    package = suites.load(suite)
    with TemporaryDirectory() as temp:
        root = Path(temp) / "demo"
        generate(root, SEED, suite, limit=limit)
        manifest = verified_manifest(root)
        sources = root / "sources"
        if getattr(package, "UNIT", "file") == "project":
            adapter = baseline.adapter(None, package.VOCABULARY, package.ROLES)
            claims = scan(sources, adapter, suite, each=(lambda project: adapter) if hasattr(package, "split") else None)
        else:
            claims = baseline.keywords(sources, suite)
        book = opened(suite, root, manifest)
    join(book, "Keyword baseline", manifest, [(claims, score_verified(manifest, claims))])
    for label, directory in extra:
        cells = [cell for cell in attempts(directory) if campaign.outcome(cell) == "completed"]
        if cells:
            join(book, label, manifest, [saved_run(cell, manifest) for cell in cells])
        else:
            book["failed"].append(label)
    return book


def measured(suite, parts):
    """One suite at one seed over the campaigns that hold it. The largest holds every case of the others."""
    held = []
    for directory, frozen, scanners in parts:
        root, manifest = campaign.trusted(directory, frozen)
        held.append((root, manifest, scanners))
    held.sort(key=lambda part: -len(part[1]["cases"]))
    root, whole, _ = held[0]
    book = opened(suite, root, whole)
    failed = []
    for _, manifest, scanners in held:
        require(all(whole["cases"].get(path) == case for path, case in manifest["cases"].items()),
                f"{suite}: the campaigns hold different cases at one seed")
        for label, cells in scanners:
            if cells:
                join(book, label, manifest, [saved_run(cell, manifest) for cell in cells])
            else:
                failed.append(label)
    known = {scanner["label"] for scanner in book["scanners"]}
    book["failed"] = sorted(set(failed) - known)
    return book


def survey(plan, base):
    """Every campaign of the plan once, by suite and seed, with the completed cells of each scanner."""
    options = plan["casebook"] if isinstance(plan.get("casebook"), dict) else {}
    found, seen = defaultdict(dict), set()
    for path in [path for entry in plan["pages"] for path in entry["campaigns"]]:
        directory = Path(base) / path
        if directory.resolve() in seen:
            continue
        seen.add(directory.resolve())
        held, renamed = campaign.read(directory), options.get("labels", {}).get(path, {})
        for frozen in held["suites"]:
            scanners = []
            for scanner in held["scanners"]:
                if not campaign.applies(scanner, frozen):
                    continue
                cells = [campaign.place(directory, frozen["id"], scanner["name"], repeat)
                         for repeat in range(1, held["repeats"] + 1)]
                states = {cell: campaign.outcome(cell) for cell in cells}
                done = [cell for cell in cells if states[cell] == "completed"]
                # A scanner that nobody has started yet is neither a result nor a failure.
                if done or "failed" in states.values():
                    scanners.append((renamed.get(scanner["name"], scanner.get("label", scanner["name"])), done))
            found[frozen["id"]].setdefault(frozen["seed"], []).append((directory, frozen, scanners))
    return found


def shelf(plan, base=Path(".")):
    """Yield every book as (suite, seed, book): the first seed, then each one that adds a scanner."""
    options = plan["casebook"] if isinstance(plan.get("casebook"), dict) else {}
    found = survey(plan, base)
    extra = defaultdict(list)
    for label, directories in options.get("attempts", {}).items():
        for path in directories:
            directory = Path(base) / path
            record = json.loads((attempts(directory)[0] / "attempt.json").read_text())
            require(record["suite"] in TOUR and record["suite"] not in found,
                    f"{path}: an attempt can only join a suite that no campaign holds")
            extra[record["suite"]].append((label, directory))
    for suite in TOUR:
        if suite not in found:
            yield suite, SEED, fresh(suite, extra[suite])
            continue
        known = set()
        for seed, parts in sorted(found[suite].items()):
            labels = {label for _, _, scanners in parts for label, cells in scanners if cells}
            if not known or labels - known:
                yield suite, seed, measured(suite, parts)
            known |= labels


def pack(book):
    """Compress a book. Repositories repeat the same files at every size, so each text is kept once."""
    texts = {}
    cases = [
        {**row, "source": {file: texts.setdefault(text, len(texts)) for file, text in row["source"].items()}}
        for row in book["cases"]
    ]
    raw = json.dumps({**book, "cases": cases, "texts": list(texts)}, separators=(",", ":")).encode()
    return base64.b64encode(gzip.compress(raw, compresslevel=9, mtime=0)).decode("ascii")


def catalog(plan, base=Path(".")):
    """Yield what the page needs to know about each book, and the script that holds it."""
    for suite, seed, book in shelf(plan, base):
        script = f'openBook("{suite}@{seed}","{pack(book)}")\n'
        yield {
            "id": suite, "seed": seed, "count": len(book["cases"]), "scanners": [s["label"] for s in book["scanners"]],
            "file": f"cases/{suite}-{seed}.js", "version": hashlib.sha256(script.encode()).hexdigest()[:12],
        }, script


def page(entries, plan=None):
    """The explorer. Each book is a script beside it, loaded when a reader opens the suite."""
    if plan is None:
        plan = {"pages": [], "casebook": True}
    payload = {"names": {name: display(name) for name in apps.VOCABULARY},
               "suites": [{"id": suite, "intro": TOUR[suite], "books": [entry for entry in entries if entry["id"] == suite]}
                          for suite in dict.fromkeys(entry["id"] for entry in entries)]}
    template = files("cbom_bench").joinpath("casebook.html").read_text(encoding="utf-8")
    before, after = template.split("__HEADER__")
    return (before.replace("__STYLE__", league.STYLE + navigation.STYLE)
            + navigation.header(plan, "cases")
            + after.replace("__THEME__", league.SCRIPT + navigation.SCRIPT)
            .replace("__DATA__", json.dumps(payload).replace("<", "\\u003c"))
            .replace("__END__", navigation.end(plan, "cases")))
