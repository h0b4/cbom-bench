import argparse
import json
from pathlib import Path

from .generate import generate
from .score import keywords, score
from .verify import verify


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate JSON key")
    return dict(items)


def main():
    parser = argparse.ArgumentParser(prog="cbom-bench")
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("generate", "verify", "keywords", "score"):
        cmd = commands.add_parser(action)
        cmd.add_argument("path", type=Path)
        if action == "generate":
            cmd.add_argument("--seed", type=int, default=42)
        if action == "score":
            cmd.add_argument("predictions", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "generate":
            manifest = generate(args.path, args.seed)
            result = {"files": len(manifest["cases"]), "seed": args.seed}
        elif args.action == "verify":
            result = {"verified": len(verify(args.path))}
        elif args.action == "keywords":
            result = keywords(args.path)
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
