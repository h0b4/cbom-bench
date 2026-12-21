import argparse
import json
import subprocess
from pathlib import Path

from . import ROLES, SUITES, USAGE
from .adapters import read_json
from .assets import catalog
from .baseline import keywords
from .compare import compare_runs, legacy_result
from .evidence import evidence
from .generate import generate
from .observe import WORKLOAD, observe
from .report import report, report_runs
from .score import score
from .verify import verify
from .workflow import demo, run, sealed_seed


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
        "run",
        help="Run a scanner adapter on a verified suite and record the attempt.",
        description="Run a scanner adapter on a verified suite. Keep its raw output, "
        "claims, score and a record of the attempt in a fresh directory.",
        epilog="Example: cbom-bench run SUITE --adapter cbom_bench.baseline -o runs/keywords",
    )
    scanner.add_argument("path", type=Path, help="verified suite directory")
    scanner.add_argument(
        "--adapter",
        required=True,
        metavar="MODULE",
        help="importable adapter module, for example scanners.semgrep",
    )
    scanner.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="adapter option such as a tool path. Repeat as needed",
    )
    scanner.add_argument(
        "-o", "--output", type=Path, required=True, help="fresh result directory"
    )
    scanner.add_argument("--label", help="run name in reports (default: tool and version)")
    scanner.add_argument(
        "--repeats",
        type=int,
        default=1,
        metavar="N",
        help="independent executions, for a scanner whose output can vary",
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
                choices=SUITES,
                default=USAGE,
                help=f"{USAGE} tests usage (default). {ROLES} tests calls and comments. "
                "The others are described in docs/suites.md.",
            )
        if action == "generate":
            seeds = cmd.add_mutually_exclusive_group()
            seeds.add_argument("--seed", type=int, default=42)
            seeds.add_argument(
                "--sealed",
                action="store_true",
                help="draw an unguessable seed for an evaluation and keep it in the manifest",
            )
            cmd.add_argument(
                "--cbom", type=Path, help="CycloneDX 1.7 asset catalog to check (see assets)"
            )
            cmd.add_argument(
                "--limit", type=int, help="keep the first projects of a project suite, in whole twin pairs"
            )
        if action == "verify":
            cmd.add_argument(
                "--evidence", action="store_true", help="emit private truth records"
            )
            cmd.add_argument(
                "--execute",
                action="store_true",
                help="also run each verified file once and require the observed calls to match",
            )
        if action == "score":
            cmd.add_argument("predictions", type=Path, help="scanner claims JSON file")
    campaign = commands.add_parser(
        "campaign",
        help="Compare many scanners on frozen suites, with repeats, and resume after any stop.",
        description="A campaign directory holds frozen suites and one attempt per suite, scanner "
        "and repeat. init creates or extends it from a plan, run does the cells that are missing, "
        "status counts them and report draws the comparison. site writes a front page and one "
        "comparison page per group of campaigns.",
    )
    campaign.add_argument("step", choices=("init", "run", "status", "summary", "report", "frontier", "site", "cell"))
    campaign.add_argument("path", type=Path, help="campaign directory; for site, the directory to write")
    campaign.add_argument("suite", nargs="?", help=argparse.SUPPRESS)
    campaign.add_argument("scanner_name", nargs="?", help=argparse.SUPPRESS)
    campaign.add_argument("repeat", nargs="?", type=int, help=argparse.SUPPRESS)
    campaign.add_argument("--plan", type=Path, help="init: JSON plan of suites, scanners and repeats. site: JSON plan of pages")
    campaign.add_argument("--jobs", type=int, default=4, help="run: cells at once")
    campaign.add_argument("--scanner", action="append", help="run: only this scanner, repeatable")
    campaign.add_argument("--only-suite", action="append", help="run: only this suite, repeatable")
    campaign.add_argument("--upto", type=int, help="run: only repeats up to this number")
    campaign.add_argument("--retries", type=int, default=1, help="run: extra tries for a failed cell")
    campaign.add_argument("-o", "--output", type=Path, help="report: HTML file to write")
    campaign.add_argument("--also", type=Path, action="append",
                          help="report: a campaign with the same suites at another seed, repeatable. "
                               "frontier: another campaign whose scanners join the comparison")
    args = parser.parse_args()
    try:
        if args.action == "campaign":
            from . import campaign as campaigns

            if args.step == "cell":
                args.scanner = args.scanner_name
            if args.step in ("init", "site") and not args.plan:
                raise ValueError(f"{args.step} needs --plan")
            return campaigns.main(args)
        if args.action == "demo":
            return demo(args.path, args.seed)
        if args.action == "run":
            options = {}
            for item in args.set:
                key, separator, value = item.partition("=")
                if not separator or not key.isidentifier() or key in options:
                    raise ValueError(f"expected one --set KEY=VALUE per option, got {item!r}")
                options[key] = value
            return run(
                args.path, args.adapter, options, args.output, args.label, args.repeats
            )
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
            seed = sealed_seed() if args.sealed else args.seed
            manifest = generate(args.path, seed, args.suite, cbom=cbom, limit=args.limit)
            result = {"files": len(manifest["cases"])}
            result.update({"sealed": True} if args.sealed else {"seed": seed})
        elif args.action == "verify":
            if args.evidence:
                result = evidence(args.path, execute=args.execute)
            elif args.execute:
                observed = observe(args.path)
                result = {
                    "verified": len(observed),
                    "executed": sum(ran is not None for ran in observed.values()),
                    "workload": WORKLOAD,
                }
            else:
                result = {"verified": len(verify(args.path))}
        elif args.action == "keywords":
            result = keywords(args.path, args.suite)
        else:
            result = score(
                args.path,
                read_json(args.predictions),
            )
    except (ValueError, OSError, subprocess.SubprocessError, SyntaxError) as exc:
        parser.error(str(exc))
    except (KeyError, TypeError, AttributeError, ImportError) as exc:
        # Usually a malformed input file. Name the error so a real bug is visible.
        parser.error(f"{type(exc).__name__}: {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
