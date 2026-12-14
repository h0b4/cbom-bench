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
from .inputs import inventory, source_files
from .report import report
from .score import score
from .verify import verified_manifest, verify_suite


def save(root, output, claims, label, purpose):
    metrics = score(root, claims)
    for name, value in (("claims", claims), ("score", metrics)):
        (output / f"{name}.json").write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n"
        )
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


def execute(root, suite, module, options, directory, label, repeat, planned):
    """One attempt. The record survives a failed scan. A score does not."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "raw").mkdir()
    inputs = inventory(source_files(root / "sources"))
    record = attempt.start(suite, inputs, module, options, repeat, planned)
    try:
        record["scanner"] = module.identity(**options)
        factory = options
        if "vocabulary" in signature(module.adapter).parameters:
            # An adapter that reads more than SHA-2 learns which names are in scope.
            package = suites.load(suite)
            factory = {
                **options,
                "vocabulary": tuple(package.VOCABULARY if package else HASH_IDS),
            }
        claims = scan(
            root / "sources", module.adapter(directory / "raw", **factory), suite
        )
        if hasattr(module, "reported"):
            record["scanner"]["reported"] = module.reported(directory / "raw")
        name = label or f"{module.NAME} {record['scanner'].get('version', '')}".strip()
        metrics = save(root, directory, claims, name, module.CLAIMS)
    except Exception as exc:
        attempt.finish(record, directory, "failed", f"{type(exc).__name__}: {exc}")
        raise
    attempt.finish(record, directory, "completed")
    return metrics


def run(root, adapter, options, output, label=None, repeats=1):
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
    output.mkdir(parents=True, exist_ok=False)
    if repeats == 1:
        metrics = execute(root, suite, module, options, output, label, 1, 1)
        print(summary(metrics, output))
        return
    completed, failures = [], []
    for index in range(1, repeats + 1):
        directory = output / f"repeat-{index:02d}"
        try:
            completed.append(
                execute(root, suite, module, options, directory, label, index, repeats)
            )
            print(f"Repeat {index}  " + summary(completed[-1], directory).split("\n")[0])
        except Exception as exc:  # Keep the planned repeats. Every failure stays on disk.
            failures.append(f"repeat {index}: {type(exc).__name__}: {exc}")
            print(f"Repeat {index}  failed. See {directory / 'attempt.json'}")
    result = stability(completed, repeats, failures)
    (output / "stability.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n"
    )
    print(
        f"{len(completed)} of {repeats} repeats completed · "
        f"{len(result['unstable'])} decisions changed between repeats\n"
        f"Details {output / 'stability.json'}"
    )
    if failures:
        raise ValueError("; ".join(failures))


def stability(completed, planned, failures):
    """How often each error appeared. One repeat never stands in for the others."""
    counts = {}
    for metrics in completed:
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
        "scores": [headline(metrics) for metrics in completed],
        "errors": rows,
        "unstable": [row for row in rows if row["repeats"] != len(completed)],
    }


def headline(metrics):
    """Usage counts for any suite, with totals only where every role was scored."""
    if "roles" in metrics:
        usage = metrics["roles"].get("uses")
    else:
        usage = metrics.get("usage", metrics)
    result = {"exact_files": metrics["exact_files"], "files": metrics["files"]}
    if usage:
        result.update({key: usage[key] for key in ("precision", "recall", "tp", "fp", "fn")})
        if result["exact_files"] is None:
            result["usage_exact_files"] = usage["exact_files"]
    return result


def summary(metrics, output):
    def percent(value):
        return "undefined" if value is None else f"{value:.1%}"

    numbers = headline(metrics)
    exact = numbers["exact_files"]
    files = (
        f"Exact files {exact}/{numbers['files']}"
        if exact is not None
        else f"Exact usage files {numbers['usage_exact_files']}/{numbers['files']}"
    )
    lines = (
        f"Usage precision {percent(numbers.get('precision'))}   "
        f"Recall {percent(numbers.get('recall'))}   {files}\n"
    )
    page = output / "report.html"
    return lines + (f"Explore {page}" if page.exists() else f"Score {output / 'score.json'}")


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
