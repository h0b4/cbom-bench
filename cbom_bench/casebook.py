"""An offline tour of every case in a fresh public seed, separate from campaign runs."""

import base64
import difflib
import gzip
import json
from collections import defaultdict
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ROLES, USAGE, apps, baseline, league, navigation, suites
from .adapters import scan
from .compare import errors
from .generate import generate
from .report import display
from .score import score_verified
from .verify import verified_manifest

SEED = 42

# Short names and questions for the navigation, in increasing scope.
TOUR = {
    USAGE: ("Hash calls", "Does the file call the hash or just name it?",
            "The verifier resolves imports and follows calls in the Python syntax tree. It checks the digest of abc against a known value."),
    ROLES: ("Changing calls", "What happens when the call changes but the comment stays?",
            "The verifier reads the call and the comment separately. Keyword search counts both as calls and reports no mentions."),
    "python-hash-semantics-v1": ("Calls, imports, text", "Can a single name play three different roles?",
            "The verifier separates calls, imported names and text. An unused import can be real even when no call runs."),
    "python-hash-crossfile-v1": ("Across files", "Who calls the hash and who provides it?",
            "The verifier follows the caller’s import to a sibling module. Select another file in the project to see how the answer moves."),
    "python-hash-libraries-v1": ("Two libraries", "Does changing the library change the answer?",
            "The verifier checks calls and comments against known digests across hashlib and PyCA. The baseline recognises only three SHA-2 names."),
    "python-apps-v1": ("Python apps", "Which calls survive the trip across modules?",
            "A closed Python interpreter follows app.py through imports, arguments and configuration. It models four cryptographic libraries."),
    "javascript-apps-v1": ("Node.js apps", "What does index.js actually invoke?",
            "The verifier checks a restricted JavaScript dialect, then records calls to Node’s crypto API while index.js runs."),
    "java-apps-v1": ("Java apps", "Which algorithms reach the Java security API?",
            "The verifier checks a restricted Java dialect, then compiles and runs Main with the JCA constructors instrumented."),
    "python-apps-hard-v1": ("Computed choices", "Can one literal change which hash runs?",
            "The Python interpreter evaluates loops, encoded names and arithmetic. Compare the twins to see what a small edit changes."),
    "python-repo-v1": ("Repositories", "Which dependency owns the cryptography?",
            "The interpreter follows main.py through the locked dependencies. Each component gets its own score. Switch components to trace a repository."),
}


def twins(rows, pairs):
    """Show only the edited lines. Java twins use different package roots."""
    projects = defaultdict(dict)
    for row in rows:
        project = row["path"].partition("/")[0]
        for file, text in row["source"].items():
            if file.endswith(".java"):
                file = file.replace(project, "<project>")
                text = text.replace(project, "<project>")
            projects[row["index"]][file] = text
    for i, pair in enumerate(pairs):
        first, second = projects[2 * i], projects[2 * i + 1]
        changes = {}
        for file in sorted(first.keys() | second.keys()):
            if first.get(file) == second.get(file):
                continue
            a, b = first.get(file, "").splitlines(), second.get(file, "").splitlines()
            changes[file] = [
                [a[start:end], b[left:right]]
                for op, start, end, left, right in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
                if op != "equal"
            ]
        yield {"name": pair["name"], "exact": pair["correct"]["present"], "changes": changes}


def example(suite, *, limit=None):
    """Run the baseline on a verified suite. Only generated source reaches the scanner."""
    package = suites.load(suite)
    projects = getattr(package, "UNIT", "file") == "project"
    components = hasattr(package, "split")
    with TemporaryDirectory() as temp:
        root = Path(temp) / "demo"
        generate(root, SEED, suite, limit=limit)
        manifest = verified_manifest(root)
        sources = root / "sources"
        if projects:
            adapter = baseline.adapter(None, package.VOCABULARY, package.ROLES)
            claims = scan(sources, adapter, suite, each=(lambda project: adapter) if components else None)
        else:
            claims = baseline.keywords(sources, suite)
        metrics = score_verified(manifest, claims)
        mistakes = defaultdict(dict)
        for path, role, algorithm, kind, _ in sorted(errors(metrics)):
            mistakes[path].setdefault(role, {}).setdefault(kind, []).append(algorithm)
        roles = package.ROLES if package else (("uses", "mentions") if suite == ROLES else ("uses",))
        predictions = claims if suite == USAGE else claims["files"]
        rows = []
        for path, case in manifest["cases"].items():
            if projects:
                directory = sources / path.partition("/")[0]
                code = {name: (directory / name).read_text() for name in sorted(case["files"])}
            else:
                code = {path: (sources / path).read_text()}
            rows.append({
                "path": path, "form": case["form"], "group": case["group"], "source": code,
                "verified": {role: case[role] for role in roles},
                "claims": {role: predictions[path][role] for role in roles if role in predictions[path]},
                "errors": mistakes.get(path, {}),
                **{key: case[key] for key in ("traits", "unknown", "index", "pair") if key in case},
            })
        rows.sort(key=lambda row: (row.get("index", 0), row["group"], row["form"], row["path"]))
        result = {"cases": rows, "roles": roles}
        if projects:
            result["traits"] = getattr(package, "TRAIT_TITLES", apps.TRAIT_TITLES)
            result["twins"] = list(twins(rows, metrics["pairs"]))
        if components:
            for row in rows:
                row["ladder"] = package.place(row["index"])[1]
        return result


def pack(data):
    """Keep the page portable and decompress only the suite a reader opens."""
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.b64encode(gzip.compress(raw, compresslevel=6, mtime=0)).decode("ascii")


def catalog():
    for suite in TOUR:
        data = example(suite)
        yield {"id": suite, "intro": TOUR[suite], "count": len(data["cases"]), "data": pack(data)}


def page(entries, plan=None):
    if plan is None:
        plan = {"pages": [], "casebook": True}
    payload = {"seed": SEED, "names": {name: display(name) for name in apps.VOCABULARY}, "suites": entries}
    template = files("cbom_bench").joinpath("casebook.html").read_text(encoding="utf-8")
    before, after = template.split("__HEADER__")
    return (before.replace("__STYLE__", league.STYLE + navigation.STYLE)
            + navigation.header(plan, "cases")
            + after.replace("__THEME__", league.SCRIPT + navigation.SCRIPT)
            .replace("__DATA__", json.dumps(payload).replace("<", "\\u003c"))
            .replace("__END__", navigation.end(plan, "cases")))
