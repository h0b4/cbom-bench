"""Private, replayable evidence for the closed Python suites."""

from . import ROLES
from .verify import VECTORS, verified_manifest


def evidence(root):
    manifest = verified_manifest(root)
    methods = {"uses": "inspect_source"}
    if manifest["suite"] == ROLES:
        methods["mentions"] = "inspect_roles"
    records = []
    coverage = {}
    for role, method in [*methods.items(), ("executed", None)]:
        counts = {"positive": 0, "negative": 0, "unknown": 0}
        coverage[role] = counts
        for path, case in sorted(manifest["cases"].items()):
            for algorithm in VECTORS:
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
                    "verifier": f"cbom_bench.verify.{method}" if method else None,
                })
    return {
        "suite": manifest["suite"],
        "seed": manifest["seed"],
        "verified": len(manifest["cases"]),
        "coverage": coverage,
        "records": records,
    }
