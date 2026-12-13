"""File-level usage claims. Require explicit results even for silent files."""

import hashlib
import re
from pathlib import Path

from .verify import VECTORS, require, verify


def keywords(sources: Path):
    files = {}
    for file in sorted(sources.glob("*.py")):
        data = file.read_bytes()
        text = data.decode().lower()
        files[file.name] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "uses": sorted(set(re.findall(r"\bsha(?:256|384|512)\b", text))),
        }
    return files


def ratio(x, n):
    return x / n if n else None


def score(root, predictions):
    cases = verify(root)
    require(
        isinstance(predictions, dict) and set(predictions) == set(cases),
        "expected exactly one result per source",
    )
    tp = fp = fn = tn = 0
    failures = []
    groups = {}
    for path, case in cases.items():
        row = predictions[path]
        require(
            isinstance(row, dict) and row.get("sha256") == case["sha256"],
            f"stale result {path}",
        )
        claims = row.get("uses")
        require(
            isinstance(claims, list)
            and all(isinstance(c, str) and c in VECTORS for c in claims)
            and len(set(claims)) == len(claims),
            f"invalid claims {path}",
        )
        found, truth = set(claims), set(case["uses"])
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
    return {
        "files": len(cases),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "exact_files": len(cases) - len(failures),
        "pairs_correct": {
            form: sum(
                g["direct"] == {a} and g[form] == (set() if form == "removed" else {a})
                for a, g in groups.items()
            )
            for form in ("alias", "wrapper", "mixed", "removed")
        },
        "pairs_per_form": len(groups),
        "failures": failures,
    }
