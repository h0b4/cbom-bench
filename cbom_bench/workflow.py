"""Guided local runs. Only completed, verified submissions get a score."""

import json
from pathlib import Path
from tempfile import mkdtemp

from . import USAGE
from .adapters import hoba, scan
from .baseline import keywords
from .generate import generate
from .report import report
from .score import score
from .verify import verify_suite


def save(root, output, claims, label, purpose):
    metrics = score(root, claims)
    for name, value in (("claims", claims), ("score", metrics)):
        (output / f"{name}.json").write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n"
        )
    report(root, claims, output / "report.html", label, purpose=purpose)
    return metrics


def run(root, executable, output):
    suite, _ = verify_suite(root)
    if suite != USAGE:
        raise ValueError("Hoba reports usage only. Choose python-hash-v1.")
    output.mkdir(parents=True, exist_ok=False)
    claims = scan(root / "sources", hoba(executable, output / "raw"))
    metrics = save(
        root,
        output,
        claims,
        "Hoba · local Clef",
        "Can Hoba distinguish a hash call from a name in text? The adapter counts each "
        "specific SHA-2 algorithm in Hoba’s findings as a usage claim for that file.",
    )
    print(summary(metrics, output))


def summary(metrics, output):
    def percent(value):
        return "undefined" if value is None else f"{value:.1%}"

    return (
        f"Usage precision {percent(metrics['precision'])}   "
        f"Recall {percent(metrics['recall'])}   "
        f"Exact files {metrics['exact_files']}/{metrics['files']}\n"
        f"Explore {output / 'report.html'}"
    )


def demo(root, seed):
    if root is None:
        Path("runs").mkdir(exist_ok=True)
        root = Path(mkdtemp(prefix="demo-", dir="runs")) / "suite"
    generate(root, seed)
    verify_suite(root)
    claims = keywords(root / "sources")
    metrics = save(
        root,
        root,
        claims,
        "Keyword baseline",
        "What goes wrong if we count every hash name as a call? This baseline searches "
        "the entire file, including comments, strings and imports.",
    )
    failure = next(row for row in metrics["failures"] if row["form"] == "mixed")
    source = (root / "sources" / failure["path"]).read_text()
    print(f"CBOM Bench  /  Keyword baseline  /  seed {seed}\n")
    print(
        f"{metrics['files']} verified files · {metrics['tp']} real uses found · "
        f"{metrics['fp']} extra claims\n"
    )
    print(f"One false alarm · {failure['path']}\n\n{source}")
    print(
        f"{failure['extra'][0].upper()} appears only in a comment. "
        "The scanner counted it as a call.\n"
    )
    print(summary(metrics, root))
    print(f"Replay  python3 -m cbom_bench score {root} {root / 'claims.json'}")
