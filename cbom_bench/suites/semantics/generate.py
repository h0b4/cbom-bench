"""Render the semantics cases with a statement of intent for each file."""

import hashlib

from . import ID, VOCABULARY

MODULE = "import hashlib\n"
NOTHING = "result = None\n"


def call(name):
    return f'result = hashlib.{name}(b"abc").hexdigest()\n'


def bind(name, symbol):
    return f"from hashlib import {name} as {symbol}\n"


def string(name):
    return f'label = "hashlib.{name}"\n'


def comment(name):
    return f'# hashlib.{name}(b"abc").hexdigest()\n'


def render(a, b, c, s):
    """Every form for one called or named algorithm with its intended roles."""
    return {
        "call": (MODULE + call(a), [a], [], []),
        "import_call": (bind(a, s) + f'result = {s}(b"abc").hexdigest()\n', [a], [a], []),
        "import_only": (bind(a, s) + NOTHING, [], [a], []),
        "call_import": (MODULE + bind(b, s) + call(a), [a], [b], []),
        "call_string": (MODULE + call(a) + string(b), [a], [], [b]),
        "call_comment": (MODULE + call(a) + comment(b), [a], [], [b]),
        "call_same_string": (MODULE + call(a) + string(a), [a], [], [a]),
        "string": (NOTHING + string(a), [], [], [a]),
        "comment": (NOTHING + comment(a), [], [], [a]),
        "all_roles": (MODULE + bind(b, s) + call(a) + comment(c), [a], [b], [c]),
    }


def build(seed):
    built = {}
    for index, a in enumerate(VOCABULARY):
        others = [VOCABULARY[(index + 1) % 3], VOCABULARY[(index + 2) % 3]]
        # One identifier per group, so a pair differs only in its one change.
        symbol = "f_" + hashlib.sha256(f"{ID}/{seed}/{a}".encode()).hexdigest()[:8]
        for form in render(a, *others, ""):
            key = hashlib.sha256(f"{ID}/{seed}/{a}/{form}".encode()).hexdigest()
            b, c = others if int(key[16], 16) % 2 else reversed(others)
            source, uses, imports, mentions = render(a, b, c, symbol)[form]
            built[key[:16] + ".py"] = (
                source.encode(),
                {
                    "group": a,
                    "form": form,
                    "uses": uses,
                    "imports": imports,
                    "mentions": mentions,
                },
            )
    return built
