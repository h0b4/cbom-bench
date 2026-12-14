"""Derive every role and the scenario from the bytes. Never execute a fixture."""

import ast
import hashlib
import io
import re
import tokenize

from ...verify import VECTORS, require
from . import ID, VOCABULARY

SYMBOL = r"f_[0-9a-f]{8}"
COMMENT = re.compile(r'# hashlib\.(\w+)\(b"abc"\)\.hexdigest\(\)', re.ASCII)
STRING = re.compile(r"hashlib\.(\w+)", re.ASCII)
# One statement per line. The order of line kinds identifies the scenario.
LINES = {
    "module": r"import hashlib",
    "bind": rf"from hashlib import \w+ as {SYMBOL}",
    "call": r'result = hashlib\.\w+\(b"abc"\)\.hexdigest\(\)',
    "bound_call": rf'result = {SYMBOL}\(b"abc"\)\.hexdigest\(\)',
    "nothing": r"result = None",
    "string": r'label = "hashlib\.\w+"',
    "comment": COMMENT.pattern,
}
FORMS = {
    ("module", "call"): "call",
    ("bind", "bound_call"): "import_call",
    ("bind", "nothing"): "import_only",
    ("module", "bind", "call"): "call_import",
    ("module", "call", "string"): "call_string",
    ("module", "call", "comment"): "call_comment",
    ("nothing", "string"): "string",
    ("nothing", "comment"): "comment",
    ("module", "bind", "call", "comment"): "all_roles",
}
# Each pair starts from one file and changes one thing.
PAIRS = {
    "remove_call": ("import_call", "import_only"),
    "add_import": ("call", "call_import"),
    "add_string": ("call", "call_string"),
    "add_comment": ("call", "call_comment"),
    "add_same_string": ("call", "call_same_string"),
    "string_to_comment": ("string", "comment"),
    "add_all": ("call", "all_roles"),
}


def name(value):
    require(value in VECTORS and value in VOCABULARY, "algorithm outside the suite")
    return value


def roles(source):
    """Resolve calls and imports through the syntax tree and text through tokens."""
    tree = ast.parse(source)
    compile(tree, "<fixture>", "exec")
    module = False
    bound = {}
    uses, imports, mentions = set(), set(), set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            require(len(node.names) == 1 and not module)
            require(node.names[0].name == "hashlib" and node.names[0].asname is None)
            module = True
        elif isinstance(node, ast.ImportFrom):
            require(node.module == "hashlib" and node.level == 0 and len(node.names) == 1)
            binding = node.names[0]
            require(binding.asname and binding.asname not in bound)
            bound[binding.asname] = name(binding.name)
            imports.add(binding.name)
        else:
            require(isinstance(node, ast.Assign) and len(node.targets) == 1)
            target, value = node.targets[0], node.value
            require(isinstance(target, ast.Name))
            if target.id == "label":
                require(isinstance(value, ast.Constant) and isinstance(value.value, str))
                match = STRING.fullmatch(value.value)
                require(match)
                mentions.add(name(match[1]))
                continue
            require(target.id == "result")
            if isinstance(value, ast.Constant):
                require(value.value is None)
                continue
            require(isinstance(value, ast.Call) and not value.args and not value.keywords)
            require(isinstance(value.func, ast.Attribute) and value.func.attr == "hexdigest")
            inner = value.func.value
            require(isinstance(inner, ast.Call) and len(inner.args) == 1 and not inner.keywords)
            argument = inner.args[0]
            require(isinstance(argument, ast.Constant) and argument.value == b"abc")
            function = inner.func
            if isinstance(function, ast.Name):
                require(function.id in bound)
                algorithm = bound[function.id]
            else:
                require(isinstance(function, ast.Attribute) and module)
                require(isinstance(function.value, ast.Name) and function.value.id == "hashlib")
                algorithm = name(function.attr)
            digest = getattr(hashlib, algorithm)(b"abc").hexdigest()
            require(digest == VECTORS[algorithm], "digest vector mismatch")
            uses.add(algorithm)
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            match = COMMENT.fullmatch(token.string)
            require(match)
            mentions.add(name(match[1]))
    return {"uses": sorted(uses), "imports": sorted(imports), "mentions": sorted(mentions)}


def scenario(source, found):
    """Name the form and its group from the line order and the resolved roles."""
    require(source.endswith("\n") and source.isascii())
    kinds = []
    for line in source[:-1].split("\n"):
        matches = [kind for kind, pattern in LINES.items() if re.fullmatch(pattern, line)]
        require(len(matches) == 1, "unsupported line")
        kinds.append(matches[0])
    form = FORMS.get(tuple(kinds))
    if form == "call_string" and found["mentions"] == found["uses"]:
        form = "call_same_string"
    require(form, "unknown scenario")
    # The group is the called algorithm, else the imported one, else the named one.
    group = (found["uses"] or found["imports"] or found["mentions"])[0]
    return form, group


def inspect(seed, sources):
    cases = {}
    for path, source in sources.items():
        found = roles(source)
        form, group = scenario(source, found)
        key = hashlib.sha256(f"{ID}/{seed}/{group}/{form}".encode()).hexdigest()
        require(path == key[:16] + ".py", f"seed or case mismatch {path}")
        symbol = "f_" + hashlib.sha256(f"{ID}/{seed}/{group}".encode()).hexdigest()[:8]
        require(
            set(re.findall(SYMBOL, source)) <= {symbol},
            f"identifier does not match the seed {path}",
        )
        # The seed fixes which other algorithm each added role names.
        index = VOCABULARY.index(group)
        others = [VOCABULARY[(index + 1) % 3], VOCABULARY[(index + 2) % 3]]
        first, second = others if int(key[16], 16) % 2 else reversed(others)
        added = {
            "call_import": ([first], []),
            "call_string": ([], [first]),
            "call_comment": ([], [first]),
            "all_roles": ([first], [second]),
        }
        if form in added:
            require(
                (found["imports"], found["mentions"]) == added[form],
                f"added role does not match the seed {path}",
            )
        cases[path] = {"group": group, "form": form, **found}
    expected = {(group, form) for group in VOCABULARY for form in (*FORMS.values(), "call_same_string")}
    require(
        len(cases) == len(expected)
        and {(case["group"], case["form"]) for case in cases.values()} == expected,
        "incomplete suite",
    )
    return cases


def pairs(cases):
    paths = {(case["group"], case["form"]): path for path, case in cases.items()}
    return [
        {
            "name": pair,
            "group": group,
            "paths": [paths[group, start], paths[group, change]],
        }
        for pair, (start, change) in PAIRS.items()
        for group in VOCABULARY
    ]
