"""File-level usage claims. Require explicit results even for silent files."""

from . import ROLES, USAGE, apps, suites
from .baseline import keywords  # Preserve the original Python API.
from .verify import VECTORS, require, verified_manifest

__all__ = ["keywords", "measure", "ratio", "score", "score_registered", "score_verified"]


def ratio(x, n):
    return x / n if n else None


def score(root, predictions):
    return score_verified(verified_manifest(root), predictions)


def score_verified(manifest, predictions):
    """Score one submission using the same verified snapshot as every other run."""
    suite, cases = manifest["suite"], manifest["cases"]
    if suites.load(suite):
        return score_registered(manifest, predictions)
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
        # A row is the digest and the claims. Anything else, such as a status
        # field reporting a failure, has no meaning here and must not pass.
        fields = {"sha256", "uses"} | ({"mentions"} if suite == ROLES else set())
        require(set(row) == fields, f"invalid row {path}")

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


def score_registered(manifest, predictions):
    """Score the roles a submission claims. Leave the others unscored, never zero."""
    suite, cases = manifest["suite"], manifest["cases"]
    package = suites.load(suite)
    require(
        isinstance(predictions, dict)
        and {"suite", "files"} <= set(predictions) <= {"suite", "files", "roles"}
        and predictions["suite"] == suite,
        "expected versioned submission",
    )
    claimed = predictions.get("roles", list(package.ROLES))
    require(
        isinstance(claimed, list)
        and claimed
        and all(isinstance(role, str) for role in claimed)
        and len(set(claimed)) == len(claimed)
        and set(claimed) <= set(package.ROLES),
        "invalid role list",
    )
    files = predictions["files"]
    require(
        isinstance(files, dict) and set(files) == set(cases),
        "expected exactly one result per source",
    )
    for path, case in cases.items():
        row = files[path]
        require(
            isinstance(row, dict) and row.get("sha256") == case["sha256"],
            f"stale result {path}",
        )
        require(set(row) == {"sha256", *claimed}, f"invalid row {path}")

    pairs = suites.part(suite, "verify").pairs(cases)
    roles, wrong = {}, {}
    for role in package.ROLES:
        if role in claimed:
            report = measure(cases, files, role, suite, package.VOCABULARY)
            wrong[role] = {failure["path"] for failure in report["failures"]}
            # A pair that never involves this role would be free credit for silence.
            involved = [
                pair for pair in pairs if any(cases[path][role] for path in pair["paths"])
            ]
            report["pairs_total"] = len(involved)
            report["pairs_correct"] = sum(
                wrong[role].isdisjoint(pair["paths"]) for pair in involved
            )
            if getattr(package, "UNIT", "file") == "project":
                report.update(apps.breakdown(cases, files, role, package.VOCABULARY, getattr(package, "GROUPS", ())))
            roles[role] = report
    # A total over fewer roles would share a name with a different denominator.
    complete = len(claimed) == len(package.ROLES)
    errors = set().union(*wrong.values())
    return {
        "suite": suite,
        "files": len(cases),
        "scored_roles": list(roles),
        "unscored_roles": [role for role in package.ROLES if role not in roles],
        "roles": roles,
        "exact_files": len(cases) - len(errors) if complete else None,
        "role_accuracy": ratio(len(cases) - len(errors), len(cases)) if complete else None,
        "pairs_total": len(pairs),
        "pairs_correct": sum(errors.isdisjoint(pair["paths"]) for pair in pairs)
        if complete
        else None,
        "pairs": [
            {
                **pair,
                "correct": {
                    role: failed.isdisjoint(pair["paths"]) for role, failed in wrong.items()
                },
            }
            for pair in pairs
        ],
    }


def measure(cases, predictions, role, suite, vocabulary=tuple(VECTORS)):
    tp = fp = fn = tn = 0
    failures = []
    groups = {}
    for path, case in cases.items():
        claims = predictions[path].get(role)
        require(
            isinstance(claims, list)
            and all(isinstance(c, str) and c in vocabulary for c in claims)
            and len(set(claims)) == len(claims),
            f"invalid {role} claims {path}",
        )
        # A claim on a decision the verifier left unknown counts nowhere.
        skip = set(case.get("unknown", {}).get(role, ()))
        found, truth = set(claims) - skip, set(case[role])
        if suite == USAGE:
            groups.setdefault(case["group"], {})[case["form"]] = found
        tp += len(found & truth)
        fp += len(found - truth)
        fn += len(truth - found)
        tn += len(set(vocabulary) - found - truth - skip)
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
