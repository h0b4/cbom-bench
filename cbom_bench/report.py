"""Build a portable, offline case explorer from revalidated submissions."""

import json
import re
from importlib.resources import files

from . import ROLES, apps, suites
from .compare import errors, evaluate_runs, records
from .verify import VECTORS


def display(algorithm):
    """Name a vocabulary id for readers, such as SHA-256 for sha256."""
    family, _, size = algorithm.partition("_")
    if re.fullmatch(r"sha\d+", family) and family != "sha3":
        return "SHA-" + family[3:] + ("/" + size if size else "")
    return algorithm.upper().replace("_", "-")


SHOWN = 12_000  # characters of one repository component that a page carries whole


def read_source(path, case=None, vocabulary=(), most=None):
    """One file, or the files of a case under their own paths.

    A project case lists its files in the manifest, by their path inside the
    project directory. With ``most``, a case longer than that keeps its first
    file and every file that spells an algorithm, and says how many it leaves out.
    """
    if not path.is_dir() and case is None:
        return path.read_text()
    if case is None or "files" not in case:
        names = [file.relative_to(path).as_posix() for file in sorted(path.rglob("*")) if file.is_file()]
    else:
        names = sorted(case["files"])
    texts = {name: (path / name).read_text() for name in names}
    if most is not None and sum(map(len, texts.values())) > most:
        first = min(texts, key=lambda name: (name.count("/"), name))
        kept = {
            name: text for name, text in texts.items()
            if name == first or apps.named(text) & set(vocabulary)
        }
        left = len(texts) - len(kept)
        if left:
            note = f"{left} more files of this case spell no algorithm name and are not shown here.\n"
            return apps.source(kept) + f"{'=' * 8} not shown\n{note}"
    return apps.source(texts)


def report_runs(root, runs, output, reference=None, *, purpose=None):
    manifest, result = evaluate_runs(root, runs, reference)
    suite = manifest["suite"]
    package = suites.load(suite)
    nested = package or suite == ROLES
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
    unit = getattr(package, "UNIT", "file") == "project"
    for path, case in manifest["cases"].items():
        shown = case
        if package:
            # A role is data here. Keep the answers apart from the fixed keys.
            shown = {key: case[key] for key in ("sha256", "group", "form")}
            shown["verified"] = {role: case[role] for role in package.ROLES}
        cases.append(
            {
                **shown,
                "path": path,
                "source": read_source(
                    root / "sources" / (path.partition("/")[0] if unit else path),
                    case if unit else None, package.VOCABULARY if package else (),
                    # A repository can hold thousands of files. The earlier suites are shown whole.
                    SHOWN if hasattr(package, "split") else None,
                ),
                "claims": [
                    (submission["files"] if nested else submission)[path]
                    for submission in runs.values()
                ],
            }
        )
    data = {
        "suite": suite,
        # Text, because a sealed seed is larger than a browser's exact integers.
        "seed": str(manifest["seed"]),
        "cases": cases,
        "reference": result["reference"],
        "purpose": purpose,
        "runs": summaries,
        "names": {
            name: display(name) for name in (package.VOCABULARY if package else VECTORS)
        },
    }
    if package:
        verifier = suites.part(suite, "verify")
        # Every run scores the same roles. The comparison refuses anything else.
        scored = result["runs"][0]["metrics"]
        data.update(
            {
                "title": package.TITLE,
                "question": package.QUESTION,
                "roles": list(package.ROLES),
                "scored_roles": scored["scored_roles"],
                "unscored_roles": scored["unscored_roles"],
                "pairs": verifier.pairs(manifest["cases"]),
                "verifier": f"{verifier.__name__}.inspect",
            }
        )
        if getattr(package, "UNIT", "file") == "project":
            # A project stands under each of its traits. One column per form would be hundreds.
            held = {trait for case in manifest["cases"].values() for trait in case["form"].split("+")}
            data["unit"] = "project"
            titles = getattr(package, "TRAIT_TITLES", apps.TRAIT_TITLES)
            data["traits"] = {trait: titles[trait] for trait in getattr(package, "TRAITS", apps.TRAITS) if trait in held}
    # Keep even user-supplied labels inert inside the script element.
    payload = json.dumps(data, ensure_ascii=True).replace("<", "\\u003c")
    template = files("cbom_bench").joinpath("explorer.html").read_text(encoding="utf-8")
    with output.open("x", encoding="utf-8") as stream:
        stream.write(template.replace("__DATA__", payload))
    return result


def report(root, claims, output, label, before=None, previous=None, *, purpose=None):
    """Write the explorer for one run, or for a run and the one before it."""
    runs = {}
    if before is not None:
        runs[previous or "Before"] = before
    if label in runs:
        raise ValueError("duplicate run label")
    runs[label] = claims
    report_runs(root, runs, output, purpose=purpose)
