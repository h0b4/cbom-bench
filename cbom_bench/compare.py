"""Compare named runs against one verified set of inputs."""

from .score import score_verified
from .verify import require, verified_manifest


def errors(report):
    if "roles" in report:
        metrics = report["roles"]
    else:
        metrics = {"uses": report.get("usage", report)}
        if "mentions" in report:
            metrics["mentions"] = report["mentions"]
    return {
        (row["path"], role, algorithm, kind, row["form"])
        for role, result in metrics.items()
        for row in result["failures"]
        for kind in ("extra", "missing")
        for algorithm in row[kind]
    }


def records(items):
    return [
        {
            "path": path,
            "role": role,
            "algorithm": algorithm,
            "error": kind,
            "form": form,
        }
        for path, role, algorithm, kind, form in sorted(items)
    ]


def changes(left, right):
    return {
        "fixed": records(left - right),
        "new": records(right - left),
        "unchanged": records(left & right),
    }


def evaluate_runs(root, runs, reference=None):
    """Score an ordered mapping of labels to claims, including single reports."""
    require(bool(runs), "expected a named run")
    for label in runs:
        require(isinstance(label, str) and label.strip(), "empty run label")
    if reference is None:
        reference = next(iter(runs))
    require(reference in runs, f"unknown reference run {reference!r}")
    manifest = verified_manifest(root)
    scores = {}
    for label, claims in runs.items():
        try:
            scores[label] = score_verified(manifest, claims)
        except ValueError as exc:
            raise ValueError(f"{label}: {exc}") from exc
    scored = {label: metrics.get("scored_roles") for label, metrics in scores.items()}
    for label, roles in scored.items():
        # A run that makes no claim for a role has no errors there. Subtracting
        # it from a run that does would report fixes nobody made.
        require(
            roles == scored[reference],
            f"{label}: scored roles {roles} differ from the reference "
            f"{scored[reference]}. Compare runs that claim the same roles",
        )
    baseline = errors(scores[reference])
    result = {
        "suite": manifest["suite"],
        "seed": manifest["seed"],
        "reference": reference,
        "runs": [
            {
                "label": label,
                "metrics": metrics,
                "changes": None
                if label == reference
                else changes(baseline, errors(metrics)),
            }
            for label, metrics in scores.items()
        ],
    }
    return manifest, result


def compare_runs(root, runs, reference=None):
    require(len(runs) >= 2, "comparison requires at least two runs")
    return evaluate_runs(root, runs, reference)[1]


def legacy_result(result):
    """Original two-file JSON contract, in input order."""
    first, second = result["runs"]
    return {"before": first["metrics"], "after": second["metrics"], **second["changes"]}


def compare(root, before, after):
    return legacy_result(compare_runs(root, {"Before": before, "After": after}))
