"""File-level usage claims. Require explicit results even for silent files."""

from . import ROLES, USAGE
from .baseline import keywords  # Preserve the original Python API.
from .verify import VECTORS, require, verified_manifest

__all__ = ["keywords", "measure", "ratio", "score", "score_verified"]


def ratio(x, n):
    return x / n if n else None


def score(root, predictions):
    return score_verified(verified_manifest(root), predictions)


def score_verified(manifest, predictions):
    """Score one submission using the same verified snapshot as every other run."""
    suite, cases = manifest["suite"], manifest["cases"]
    if suite == ROLES:
        require(
            isinstance(predictions, dict)
            and set(predictions) == {"suite", "files"}
            and predictions["suite"] == suite,
            "expected versioned role submission",
        )
        predictions = predictions["files"]
    require(
        isinstance(predictions, dict) and set(predictions) == set(cases),
        "expected exactly one result per source",
    )
    for path, case in cases.items():
        row = predictions[path]
        require(
            isinstance(row, dict) and row.get("sha256") == case["sha256"],
            f"stale result {path}",
        )
        if suite == ROLES:
            require(set(row) == {"sha256", "uses", "mentions"}, f"invalid row {path}")

    usage = measure(cases, predictions, "uses", suite)
    if suite == USAGE:
        return usage

    mentions = measure(cases, predictions, "mentions", suite)
    errors = {f["path"] for report in (usage, mentions) for f in report["failures"]}
    correct = {
        (case["group"], case["form"])
        for path, case in cases.items() if path not in errors
    }
    pairs = [
        {"from": a, "to": b, "correct": (a, a) in correct and (a, b) in correct}
        for a in VECTORS for b in VECTORS if a != b
    ]
    return {
        "suite": suite,
        "usage": usage,
        "mentions": mentions,
        "exact_files": len(correct),
        "role_accuracy": ratio(len(correct), len(cases)),
        "pairs_correct": sum(pair["correct"] for pair in pairs),
        "pairs": pairs,
    }


def measure(cases, predictions, role, suite):
    tp = fp = fn = tn = 0
    failures = []
    groups = {}
    for path, case in cases.items():
        claims = predictions[path].get(role)
        require(
            isinstance(claims, list)
            and all(isinstance(c, str) and c in VECTORS for c in claims)
            and len(set(claims)) == len(claims),
            f"invalid {role} claims {path}",
        )
        found, truth = set(claims), set(case[role])
        if suite == USAGE:
            groups.setdefault(case["group"], {})[case["form"]] = found
        tp += len(found & truth)
        fp += len(found - truth)
        fn += len(truth - found)
        tn += len(set(VECTORS) - found - truth)
        if found != truth:
            failures.append(
                {
                    "path": path,
                    "form": case["form"],
                    "extra": sorted(found - truth),
                    "missing": sorted(truth - found),
                }
            )
    report = {
        "files": len(cases),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "exact_files": len(cases) - len(failures),
        "failures": failures,
    }
    if suite == USAGE:
        report["pairs_correct"] = {
            form: sum(
                g["direct"] == {a} and g[form] == (set() if form == "removed" else {a})
                for a, g in groups.items()
            )
            for form in ("alias", "wrapper", "mixed", "removed")
        }
        report["pairs_per_form"] = len(groups)
    return report
