"""Example revision of the keyword baseline that reads Python identifiers only.

It skips strings and comments and still sees unused imports. Run it through
``cbom-bench run SUITE --adapter scanners.keywords_code_only -o OUT`` or print
a usage-suite submission with ``python3 -m scanners.keywords_code_only SOURCES``.

In a project suite every in-scope algorithm that an identifier spells is a
claim that the algorithm is present, so ``PBKDF2HMAC`` lists pbkdf2 and hmac.
A name passed as a string, as in ``hashlib.new("sha1")``, is not read. The
reader is Python's own tokenizer. A Java or JavaScript suite is refused.
"""

import json
import sys
import tokenize
from pathlib import Path

from cbom_bench import VERSION
from cbom_bench.adapters import scan

from ._local import claimed, language, spelled

NAME = "keywords-code-only"
CLAIMS = (
    "Each Python identifier that spells an in-scope algorithm is one claim for its "
    "file: of usage in a file suite, where only sha256, sha384 and sha512 are read, "
    "and of presence in a project suite."
)


def identifiers(path):
    with path.open("rb") as source:
        return {
            token.string
            for token in tokenize.tokenize(source.readline)
            if token.type == tokenize.NAME
        }


def keywords_code_only(sources):
    """Match Python identifiers only, so comments and strings are skipped."""
    rows = {}
    for path in sources.rglob("*.py"):
        found = {name.lower() for name in identifiers(path)}
        rows[path.relative_to(sources).as_posix()] = {
            "uses": sorted(found & {"sha256", "sha384", "sha512"})
        }
    return rows


def present(sources, vocabulary):
    """Every in-scope id that an identifier of each file spells."""
    return {
        path.relative_to(sources).as_posix(): {
            "present": sorted(
                set().union(*(spelled(name, vocabulary) for name in identifiers(path)))
            )
        }
        for path in sources.rglob("*.py")
    }


def identity():
    return {"name": NAME, "version": VERSION, "settings": {}}


def adapter(output, vocabulary=None, roles=("uses",), extensions=(".py",)):
    if language(extensions) != "python":
        raise ValueError(f"{NAME} does not analyse {language(extensions)}")
    if claimed(roles) == "present":
        return lambda directory: present(directory, vocabulary)
    return keywords_code_only


if __name__ == "__main__":
    print(json.dumps(scan(Path(sys.argv[1]), keywords_code_only), indent=2))
