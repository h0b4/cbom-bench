"""Example revision of the keyword scanner for the usage suite."""

import json
import sys
import tokenize
from pathlib import Path

from cbom_bench.adapters import scan


def keywords_code_only(sources):
    """Match Python identifiers only, so comments and strings are skipped."""
    rows = {}
    for path in sources.glob("*.py"):
        with path.open("rb") as source:
            identifiers = {
                token.string.lower()
                for token in tokenize.tokenize(source.readline)
                if token.type == tokenize.NAME
            }
        rows[path.name] = {"uses": sorted(identifiers & {"sha256", "sha384", "sha512"})}
    return rows


if __name__ == "__main__":
    print(json.dumps(scan(Path(sys.argv[1]), keywords_code_only), indent=2))
