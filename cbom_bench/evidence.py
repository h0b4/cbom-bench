"""Private, replayable evidence for the closed Python suites."""

from . import ROLES, suites
from .observe import WORKLOAD, observable, observed_manifest
from .verify import VECTORS, verified_manifest

RUNNER = "cbom_bench.observe.run_file"


def evidence(root, execute=False):
    """Export every assertion. With ``execute`` also run each file once.

    An executed negative holds for the named workload alone. A file that could
    not be observed, or an algorithm the tracer cannot see, stays unknown.
    """
    observed = None
    if execute:
        manifest, observed = observed_manifest(root)
    else:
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
    traced = observable(vocabulary)
    for role, method in [*methods.items(), ("executed", RUNNER if execute else None)]:
        counts = {"positive": 0, "negative": 0, "unknown": 0}
        coverage[role] = counts
        for path, case in sorted(manifest["cases"].items()):
            ran = observed[path] if execute else None
            for algorithm in vocabulary:
                status = "unknown"
                if role != "executed":
                    status = "positive" if algorithm in case[role] else "negative"
                elif ran is not None and algorithm in traced:
                    status = "positive" if algorithm in ran else "negative"
                counts[status] += 1
                records.append({
                    "path": path,
                    "sha256": case["sha256"],
                    "algorithm": algorithm,
                    "role": role,
                    "status": status,
                    "verifier": method,
                })
    report = {
        "suite": manifest["suite"],
        "seed": manifest["seed"],
        "verified": len(manifest["cases"]),
        "coverage": coverage,
        "records": records,
    }
    if execute:
        report["workload"] = WORKLOAD
    return report
