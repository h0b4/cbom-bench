import argparse
import json
from pathlib import Path

from . import ROLES, USAGE
from .baseline import keywords
from .evidence import evidence
from .generate import generate
from .score import score
from .verify import verify


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate JSON key")
    return dict(items)


def main():
    parser = argparse.ArgumentParser(
        prog="cbom-bench",
        description="Check whether a scanner distinguishes Python hash calls from mentions.",
        epilog="Start with generate runs/demo --seed 42, then verify runs/demo.",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    steps = {
        "generate": "Create a fresh suite with public sources and a private manifest.",
        "verify": "Check the suite and optionally export private evidence.",
        "keywords": "Try the bundled scanner on the sources directory alone.",
        "score": "Find extra and missing claims in a completed submission.",
    }
    for action, description in steps.items():
        cmd = commands.add_parser(action, help=description, description=description)
        cmd.add_argument(
            "path", type=Path,
            help="sources directory" if action == "keywords" else "suite directory",
        )
        if action in ("generate", "keywords"):
            cmd.add_argument(
                "--suite", choices=(USAGE, ROLES), default=USAGE,
                help=f"{USAGE} tests usage (default). {ROLES} tests calls and comments.",
            )
        if action == "generate":
            cmd.add_argument("--seed", type=int, default=42)
        if action == "verify":
            cmd.add_argument("--evidence", action="store_true", help="emit private truth records")
        if action == "score":
            cmd.add_argument("predictions", type=Path, help="scanner claims JSON file")
    args = parser.parse_args()
    try:
        if args.action == "generate":
            manifest = generate(args.path, args.seed, args.suite)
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
                json.loads(args.predictions.read_text(), object_pairs_hook=unique),
            )
    except (
        ValueError,
        OSError,
        SyntaxError,
        KeyError,
        TypeError,
        AttributeError,
    ) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
