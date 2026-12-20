"""Guided local runs. Only completed, verified submissions get a score."""

import json
import secrets
from importlib import import_module
from inspect import signature
from pathlib import Path
from tempfile import mkdtemp

from . import ROLES, attempt, suites
from .adapters import scan
from .assets import HASH_IDS
from .baseline import keywords
from .compare import errors, records
from .generate import generate
from .inputs import digests, inventory, source_files
from .report import report
from .score import score, score_verified
from .verify import verified_manifest, verify_suite


def save(root, output, claims, label, purpose, manifest=None):
    """Write claims and score. ``manifest`` is one already verified for ``root``.

    With it the suite is not verified again and no explorer page is written,
    which is what a campaign of many attempts on one frozen suite needs.
    """
    metrics = score(root, claims) if manifest is None else score_verified(manifest, claims)
    for name, value in (("claims", claims), ("score", metrics)):
        (output / f"{name}.json").write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n"
        )
    if manifest is None:
        report(root, claims, output / "report.html", label, purpose=purpose)
    return metrics


def load_adapter(name):
    """Import a scanner adapter by module name and check its interface."""
    module = import_module(name)
    missing = [
        attribute
        for attribute in ("NAME", "CLAIMS", "identity", "adapter")
        if not hasattr(module, attribute)
    ]
    if missing:
        raise ValueError(f"{name} is not a scanner adapter. Missing {', '.join(missing)}")
    return module


RESULTS = ("claims.json", "score.json", "report.html")


def hints(suite):
    """What an adapter may ask to be told about the suite it scans."""
    package = suites.load(suite)
    return {
        "vocabulary": tuple(package.VOCABULARY if package else HASH_IDS),
        "roles": tuple(package.ROLES if package else ("uses",)),
        "extensions": tuple(getattr(package, "EXTENSIONS", (".py",))),
        "entry": getattr(package, "ENTRY", None),
        # How a project divides into the cases that are scored, where it does.
        "split": getattr(package, "split", None),
    }


ONE = ("_median", "_p95")


def reported(module, raw, projects=None):
    """What the tool said about its own work, or None when its adapter reads nothing of the kind.

    Where every project was one invocation, each project's report is added to
    ``projects`` and the attempt gets their sum. A figure that describes one
    request, such as a median, has no sum and stays with its project.
    """
    if not hasattr(module, "reported"):
        return None
    if not projects:
        return module.reported(raw)
    total = {}
    for project, row in projects.items():
        row["reported"] = module.reported(raw / project)
        for key, value in row["reported"].items():
            if isinstance(value, (int, float)) and not isinstance(value, bool) and not key.endswith(ONE):
                total[key] = total.get(key, 0) + value
    return {key: round(value, 6) if isinstance(value, float) else value for key, value in total.items()}


def execute(root, suite, module, options, directory, label, repeat, planned, manifest=None, extra=None):
    """One attempt. The record survives a failed scan. A score does not.

    ``extra`` holds what the caller can tell an adapter that asks for it by
    name, such as a shared cache directory or the number of this repeat.
    """
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "raw").mkdir()
    # Replaced below by the digests of the bytes the scanner was given.
    inputs = inventory(digests(source_files(root / "sources")))
    record = attempt.start(suite, inputs, module, options, repeat, planned)
    try:
        record["scanner"] = module.identity(**options)
        # An adapter that reads more than SHA-2 learns which names are in
        # scope, and one that reads more than Python which files and roles.
        accepted = signature(module.adapter).parameters
        factory = {
            **options,
            **{
                key: value
                for key, value in {**hints(suite), **(extra or {})}.items()
                if key in accepted
            },
        }
        timings = {}
        if getattr(suites.load(suite), "INVOCATION", "suite") == "project":
            # A repository is one invocation with its own raw output, so its time and cost are its own.
            def each(project):
                (directory / "raw" / project).mkdir()
                return module.adapter(directory / "raw" / project, **factory)

            # Only an adapter that says its work is waiting on a service has projects overlap.
            jobs = int(options.get("jobs", 1)) if getattr(module, "CONCURRENT", False) else 1
            claims = scan(root / "sources", None, suite, each=each, timings=timings, jobs=jobs)
        else:
            claims = scan(
                root / "sources", module.adapter(directory / "raw", **factory), suite
            )
        rows = claims["files"] if "files" in claims and "suite" in claims else claims
        record["inputs"] = inventory({path: row["sha256"] for path, row in rows.items()})
        if timings:
            record["projects"] = timings
        told = reported(module, directory / "raw", timings)
        if told is not None:
            record["scanner"]["reported"] = told
        name = label or f"{module.NAME} {record['scanner'].get('version', '')}".strip()
        metrics = save(root, directory, claims, name, module.CLAIMS, manifest)
    except BaseException as exc:
        # An interrupted or failed attempt keeps its raw output and no result.
        for result in RESULTS:
            (directory / result).unlink(missing_ok=True)
        attempt.finish(record, directory, "failed", f"{type(exc).__name__}: {exc}")
        raise
    attempt.finish(record, directory, "completed")
    return metrics


def run(root, adapter, options, output, label=None, repeats=1):
    """Run a trusted adapter module in this process.

    The scanner it starts sees a detached copy of the sources. The adapter's
    own code is not confined, so only run adapters you have read.
    """
    manifest = verified_manifest(root)
    suite = manifest["suite"]
    module = load_adapter(adapter)
    if suite == ROLES and "mentions" not in getattr(module, "ROLES", ("uses",)):
        raise ValueError(
            f"{module.NAME} claims usage only and {ROLES} needs mentions in every row. "
            "Choose python-hash-v1 or python-hash-semantics-v1."
        )
    if repeats < 1:
        raise ValueError("expected at least one repeat")
    if label is not None and not label.strip():
        raise ValueError("empty run label")
    output.mkdir(parents=True, exist_ok=False)
    if repeats == 1:
        metrics = execute(root, suite, module, options, output, label, 1, 1)
        print(summary(metrics, output))
        return
    completed, failures = [], []
    for index in range(1, repeats + 1):
        directory = output / f"repeat-{index:02d}"
        try:
            metrics = execute(root, suite, module, options, directory, label, index, repeats)
        except Exception as exc:  # Keep the planned repeats. Every failure stays on disk.
            failures.append(f"repeat {index}: {type(exc).__name__}: {exc}")
            print(f"Repeat {index}  failed. See {directory / 'attempt.json'}")
            continue
        completed.append(metrics)
        print(f"Repeat {index}  " + summary(metrics, directory).split("\n")[0])
    result = stability(completed, repeats, failures)
    (output / "stability.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n"
    )
    changed = (
        f"{len(result['unstable'])} decisions changed between repeats"
        if result["comparable"]
        else "repeats scored different roles, so they were not compared"
    )
    print(
        f"{len(completed)} of {repeats} repeats completed · {changed}\n"
        f"Details {output / 'stability.json'}"
    )
    if failures or not result["comparable"]:
        raise ValueError("; ".join(failures) or "repeats scored different roles")


def stability(completed, planned, failures):
    """How often each error appeared. One repeat never stands in for the others."""
    scopes = {tuple(metrics.get("scored_roles") or ()) for metrics in completed}
    # A repeat that makes no claim for a role has no errors there. Counting
    # that as agreement or as a change would invent a result.
    comparable = len(scopes) <= 1
    counts = {}
    for metrics in completed if comparable else ():
        for error in errors(metrics):
            counts[error] = counts.get(error, 0) + 1
    rows = [
        {**row, "repeats": counts[key]}
        for key in sorted(counts)
        for row in records([key])
    ]
    return {
        "planned": planned,
        "completed": len(completed),
        "failed": failures,
        "comparable": comparable,
        "scores": [headline(metrics) for metrics in completed],
        "errors": rows,
        "unstable": [row for row in rows if row["repeats"] != len(completed)],
    }


def headline(metrics):
    """Usage counts for any suite, with totals only where every role was scored."""
    if "roles" in metrics:
        usage = metrics["roles"].get("uses")
        files = metrics["files"]
    else:
        usage = metrics.get("usage", metrics)
        files = usage["files"]
    result = {"exact_files": metrics["exact_files"], "files": files}
    if "roles" in metrics:
        result["scored_roles"] = metrics["scored_roles"]
    if usage:
        result.update({key: usage[key] for key in ("precision", "recall", "tp", "fp", "fn")})
        result["usage_exact_files"] = usage["exact_files"]
    return result


def summary(metrics, output):
    def percent(value):
        return "undefined" if value is None else f"{value:.1%}"

    numbers = headline(metrics)
    total = numbers["files"]
    if numbers["exact_files"] is not None:
        files = f"Exact files {numbers['exact_files']}/{total}"
    elif "usage_exact_files" in numbers:
        files = f"Exact usage files {numbers['usage_exact_files']}/{total}"
    else:
        files = f"{total} files, scored for {', '.join(numbers['scored_roles'])}"
    usage = (
        f"Usage precision {percent(numbers['precision'])}   "
        f"Recall {percent(numbers['recall'])}   "
        if "precision" in numbers
        else "Usage not claimed   "
    )
    page = output / "report.html"
    return (
        usage + files + "\n"
        + (f"Explore {page}" if page.exists() else f"Score {output / 'score.json'}")
    )


def demo(root, seed):
    if root is None:
        Path("runs").mkdir(exist_ok=True)
        root = Path(mkdtemp(prefix="demo-", dir="runs")) / "suite"
    generate(root, seed)
    verify_suite(root)
    claims = keywords(root / "sources")
    metrics = save(
        root,
        root,
        claims,
        "Keyword baseline",
        "What goes wrong if we count every hash name as a call? This baseline searches "
        "the entire file, including comments, strings and imports.",
    )
    failure = next(row for row in metrics["failures"] if row["form"] == "mixed")
    source = (root / "sources" / failure["path"]).read_text()
    print(f"CBOM Bench  /  Keyword baseline  /  seed {seed}\n")
    print(
        f"{metrics['files']} verified files · {metrics['tp']} real uses found · "
        f"{metrics['fp']} extra claims\n"
    )
    print(f"One false alarm · {failure['path']}\n\n{source}")
    print(
        f"{failure['extra'][0].upper()} appears only in a comment. "
        "The scanner counted it as a call.\n"
    )
    print(summary(metrics, root))
    print(f"Replay  python3 -m cbom_bench score {root} {root / 'claims.json'}")


def sealed_seed():
    """A seed nobody can guess from filenames. It stays in the private manifest."""
    return secrets.randbits(128)
