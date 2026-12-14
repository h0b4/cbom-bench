"""Build a portable, offline case explorer from revalidated submissions."""

import json
from importlib.resources import files

from . import ROLES, suites
from .compare import errors, evaluate_runs, records


def report_runs(root, runs, output, reference=None, *, purpose=None):
    manifest, result = evaluate_runs(root, runs, reference)
    if suites.load(manifest["suite"]):
        raise ValueError(
            f"the HTML explorer does not show {manifest['suite']} yet. Omit -o for JSON"
        )
    roles = manifest["suite"] == ROLES
    # Store each run's errors once. The viewer can pivot to any reference
    # without embedding every pairwise comparison or rerunning a scanner.
    summaries = []
    for run in result["runs"]:
        metrics = run["metrics"]
        summaries.append(
            {
                "label": run["label"],
                "metrics": metrics,
                "errors": records(errors(metrics)),
            }
        )

    cases = []
    for path, case in manifest["cases"].items():
        cases.append(
            {
                **case,
                "path": path,
                "source": (root / "sources" / path).read_text(),
                "claims": [
                    (submission["files"] if roles else submission)[path]
                    for submission in runs.values()
                ],
            }
        )
    data = {
        "suite": manifest["suite"],
        "seed": manifest["seed"],
        "cases": cases,
        "reference": result["reference"],
        "purpose": purpose,
        "runs": summaries,
    }
    # Keep even user-supplied labels inert inside the script element.
    payload = json.dumps(data, ensure_ascii=True).replace("<", "\\u003c")
    template = files("cbom_bench").joinpath("explorer.html").read_text(encoding="utf-8")
    with output.open("x", encoding="utf-8") as stream:
        stream.write(template.replace("__DATA__", payload))
    return result


def report(root, claims, output, label, before=None, previous=None, *, purpose=None):
    """Write the explorer where it exists. A later suite has JSON results only."""
    if isinstance(claims, dict) and suites.load(claims.get("suite")):
        return
    runs = {}
    if before is not None:
        runs[previous or "Before"] = before
    if label in runs:
        raise ValueError("duplicate run label")
    runs[label] = claims
    report_runs(root, runs, output, purpose=purpose)
