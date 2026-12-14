"""Example revision of the keyword baseline that reads Python identifiers only.

It skips strings and comments and still sees unused imports. Run it through
``cbom-bench run SUITE --adapter scanners.keywords_code_only -o OUT`` or print
a usage-suite submission with ``python3 -m scanners.keywords_code_only SOURCES``.
"""

import json
import sys
import tokenize
from pathlib import Path

from cbom_bench import VERSION
from cbom_bench.adapters import scan

NAME = "keywords-code-only"
CLAIMS = "Each Python identifier spelled sha256, sha384 or sha512 is one usage claim."


def keywords_code_only(sources):
    """Match Python identifiers only, so comments and strings are skipped."""
    rows = {}
    for path in sources.rglob("*.py"):
        with path.open("rb") as source:
            identifiers = {
                token.string.lower()
                for token in tokenize.tokenize(source.readline)
                if token.type == tokenize.NAME
            }
        rows[path.relative_to(sources).as_posix()] = {
            "uses": sorted(identifiers & {"sha256", "sha384", "sha512"})
        }
    return rows


def identity():
    return {"name": NAME, "version": VERSION, "settings": {}}


def adapter(output):
    return keywords_code_only


if __name__ == "__main__":
    print(json.dumps(scan(Path(sys.argv[1]), keywords_code_only), indent=2))
