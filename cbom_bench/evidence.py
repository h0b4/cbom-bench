"""Private, replayable evidence for the closed Python suites."""

from . import ROLES, suites
from .verify import VECTORS, verified_manifest


def evidence(root):
    manifest = verified_manifest(root)
    package = suites.load(manifest["suite"])
    methods = {"uses": "cbom_bench.verify.inspect_source"}
    vocabulary = VECTORS
    if manifest["suite"] == ROLES:
        methods["mentions"] = "cbom_bench.verify.inspect_roles"
    elif package:
        methods = {role: f"{package.__name__}.verify.inspect" for role in package.ROLES}
        vocabulary = package.VOCABULARY
    records = []
    coverage = {}
    for role, method in [*methods.items(), ("executed", None)]:
        counts = {"positive": 0, "negative": 0, "unknown": 0}
        coverage[role] = counts
        for path, case in sorted(manifest["cases"].items()):
            for algorithm in vocabulary:
                status = "unknown"
                if method:
                    status = "positive" if algorithm in case[role] else "negative"
                counts[status] += 1
                records.append({
                    "path": path,
                    "sha256": case["sha256"],
                    "algorithm": algorithm,
                    "role": role,
                    "status": status,
                    "verifier": method,
                })
    return {
        "suite": manifest["suite"],
        "seed": manifest["seed"],
        "verified": len(manifest["cases"]),
        "coverage": coverage,
        "records": records,
    }
