import argparse
import json
import subprocess
from pathlib import Path

from . import ROLES, USAGE
from .adapters import read_json
from .assets import catalog
from .baseline import keywords
from .compare import compare_runs, legacy_result
from .evidence import evidence
from .generate import generate
from .report import report, report_runs
from .score import score
from .verify import verify
from .workflow import demo, run


def comparison_inputs(args):
    if args.run:
        if args.files or args.previous or args.label:
            raise ValueError(
                "use --run NAME=PATH for every input, without positional files or labels"
            )
        entries = []
        for spec in args.run:
            name, separator, path = spec.partition("=")
            if not separator or not path:
                raise ValueError("expected --run NAME=PATH")
            entries.append((name.strip(), Path(path)))
    else:
        if len(args.files) != 2 or args.reference is not None:
            raise ValueError(
                "provide two claims files or repeat --run NAME=PATH with optional --reference NAME"
            )
        entries = [
            (args.previous or "Before", args.files[0]),
            (args.label or "After", args.files[1]),
        ]
    if len(entries) < 2:
        raise ValueError("comparison requires at least two runs")
    runs = {}
    for name, path in entries:
        if not name.strip() or name in runs:
            raise ValueError(f"empty or duplicate run label {name!r}")
        runs[name] = read_json(path)
    return runs


def main():
    parser = argparse.ArgumentParser(
        prog="cbom-bench",
        description="Check whether a scanner distinguishes Python hash calls from mentions.",
        epilog="New here? Run python3 -m cbom_bench demo for a guided example.",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser(
        "assets", help="Print the CycloneDX 1.7 generation catalog for the v1 suites."
    )
    guided = commands.add_parser(
        "demo", help="Run a guided example and write a local report."
    )
    guided.add_argument("path", nargs="?", type=Path, help="fresh suite directory")
    guided.add_argument("--seed", type=int, default=42)
    scanner = commands.add_parser(
        "run", help="Evaluate Hoba using local Clef on a verified usage suite."
    )
    scanner.add_argument("path", type=Path)
    scanner.add_argument("--hoba", required=True, help="Hoba CLI executable")
    scanner.add_argument(
        "-o", "--output", type=Path, required=True, help="fresh result directory"
    )
    for action, help_text in (
        ("report", "Build an offline case explorer from scanner claims."),
        ("compare", "Compare scanner runs, releases or settings on the same files."),
    ):
        cmd = commands.add_parser(action, help=help_text, description=help_text)
        cmd.add_argument("path", type=Path, help="verified suite directory")
        cmd.add_argument(
            "--purpose", help="Explain the experiment at the top of the HTML report."
        )
        if action == "compare":
            cmd.epilog = (
                "Example: cbom-bench compare SUITE --run v1=previous.json "
                "--run v2=current.json --run Other=other.json --reference v1 -o changes.html"
            )
            cmd.add_argument(
                "files",
                nargs="*",
                type=Path,
                help="shorthand for two inputs in reference, candidate order",
            )
            cmd.add_argument(
                "--run",
                action="append",
                metavar="NAME=PATH",
                help="repeat for each scanner, version or configuration",
            )
            cmd.add_argument(
                "--reference",
                metavar="NAME",
                help="reference for changes (default: first --run)",
            )
            cmd.add_argument("--previous", help="first positional run label")
            cmd.add_argument("--label", help="second positional run label")
        else:
            cmd.add_argument("predictions", type=Path, help="claims JSON")
            cmd.add_argument("--label", default="Scanner")
        cmd.add_argument(
            "-o",
            "--output",
            type=Path,
            required=action == "report",
            help="new HTML file",
        )
    steps = {
        "generate": "Create a fresh suite with public sources and a private manifest.",
        "verify": "Check the suite and optionally export private evidence.",
        "keywords": "Try the bundled scanner on the sources directory alone.",
        "score": "Find extra and missing claims in a completed submission.",
    }
    for action, description in steps.items():
        cmd = commands.add_parser(action, help=description, description=description)
        cmd.add_argument(
            "path",
            type=Path,
            help="sources directory" if action == "keywords" else "suite directory",
        )
        if action in ("generate", "keywords"):
            cmd.add_argument(
                "--suite",
                choices=(USAGE, ROLES),
                default=USAGE,
                help=f"{USAGE} tests usage (default). {ROLES} tests calls and comments.",
            )
        if action == "generate":
            cmd.add_argument("--seed", type=int, default=42)
            cmd.add_argument(
                "--cbom", type=Path, help="CycloneDX 1.7 asset catalog (see assets)"
            )
        if action == "verify":
            cmd.add_argument(
                "--evidence", action="store_true", help="emit private truth records"
            )
        if action == "score":
            cmd.add_argument("predictions", type=Path, help="scanner claims JSON file")
    args = parser.parse_args()
    try:
        if args.action == "demo":
            return demo(args.path, args.seed)
        if args.action == "run":
            return run(args.path, args.hoba, args.output)
        if args.action == "report":
            report(
                args.path,
                read_json(args.predictions),
                args.output,
                args.label,
                purpose=args.purpose,
            )
            print(f"Explore {args.output}")
            return
        if args.action == "compare":
            if args.purpose and not args.output:
                parser.error("--purpose requires an HTML output (-o)")
            runs = comparison_inputs(args)
            if args.output:
                result = report_runs(
                    args.path, runs, args.output, args.reference, purpose=args.purpose
                )
                print(f"Reference  {result['reference']}")
                for entry in result["runs"]:
                    diff = entry["changes"]
                    if diff is not None:
                        print(
                            f"{entry['label']}  {len(diff['fixed'])} fixed · {len(diff['new'])} new · "
                            f"{len(diff['unchanged'])} persistent errors"
                        )
                print(f"Explore {args.output}")
                return
            result = compare_runs(args.path, runs, args.reference)
            if not args.run:
                result = legacy_result(result)
        elif args.action == "assets":
            result = catalog()
        elif args.action == "generate":
            cbom = read_json(args.cbom) if args.cbom else None
            if args.cbom and cbom is None:
                raise ValueError("expected a CycloneDX catalog")
            manifest = generate(args.path, args.seed, args.suite, cbom=cbom)
            result = {"files": len(manifest["cases"]), "seed": args.seed}
        elif args.action == "verify":
            if args.evidence:
                result = evidence(args.path)
            else:
                result = {"verified": len(verify(args.path))}
        elif args.action == "keywords":
            result = keywords(args.path, args.suite)
        else:
            result = score(
                args.path,
                read_json(args.predictions),
            )
    except (
        ValueError,
        OSError,
        subprocess.CalledProcessError,
        SyntaxError,
        KeyError,
        TypeError,
        AttributeError,
    ) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
