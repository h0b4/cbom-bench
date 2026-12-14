"""Resolve each caller's import to a sibling file and derive both roles from the bytes.

Never execute a fixture.
"""

import ast
import hashlib
import re

from ...verify import VECTORS, require
from . import ID, VOCABULARY

MODULE = r"m_[0-9a-f]{8}"
FUNCTION = r"f_[0-9a-f]{8}"
ALIAS = r"g_[0-9a-f]{8}"
# The exact text of a provider. Only the function and the algorithm vary.
PROVIDER = (
    rf"import hashlib\ndef {FUNCTION}\(data\):\n"
    r"    return hashlib\.\w+\(data\)\.hexdigest\(\)\n"
)
# A caller is one import line and one result line. The two kinds name its form.
LINES = {
    "from": rf"from {MODULE} import {FUNCTION}",
    "module": rf"import {MODULE}",
    "alias": rf"from {MODULE} import {FUNCTION} as {ALIAS}",
    "call": rf'result = {FUNCTION}\(b"abc"\)',
    "module_call": rf'result = {MODULE}\.{FUNCTION}\(b"abc"\)',
    "alias_call": rf'result = {ALIAS}\(b"abc"\)',
    "nothing": r"result = None",
}
FORMS = {
    ("from", "call"): "from_import",
    ("module", "module_call"): "module_import",
    ("alias", "alias_call"): "alias_import",
    ("from", "nothing"): "removed",
}
# The files of each project by the suffix of their form.
PARTS = {form: ("", ".provider") for form in FORMS.values()} | {
    "decoy_provider": ("", ".provider", ".decoy"),
    "swapped_provider": ("", ".provider", ".decoy"),
}
# Each pair starts from one project and changes one thing in its caller.
PAIRS = {
    "module_import": "from_import",
    "alias_import": "from_import",
    "removed": "from_import",
    "swapped_provider": "decoy_provider",
}


def provider(source):
    """The function a provider defines and the constructor its body calls."""
    require(re.fullmatch(PROVIDER, source, re.ASCII), "unsupported provider")
    tree = ast.parse(source)
    compile(tree, "<fixture>", "exec")
    require(len(tree.body) == 2)
    module, function = tree.body
    require(isinstance(module, ast.Import) and len(module.names) == 1)
    require(module.names[0].name == "hashlib" and module.names[0].asname is None)
    require(isinstance(function, ast.FunctionDef) and not function.decorator_list)
    require(function.returns is None and not getattr(function, "type_params", []))
    require(
        ast.dump(function.args) == ast.dump(ast.parse("def f(data): pass").body[0].args)
    )
    require(len(function.body) == 1 and isinstance(function.body[0], ast.Return))
    value = function.body[0].value
    require(isinstance(value, ast.Call) and not value.args and not value.keywords)
    require(isinstance(value.func, ast.Attribute) and value.func.attr == "hexdigest")
    inner = value.func.value
    require(isinstance(inner, ast.Call) and len(inner.args) == 1 and not inner.keywords)
    require(isinstance(inner.args[0], ast.Name) and inner.args[0].id == "data")
    constructor = inner.func
    require(isinstance(constructor, ast.Attribute))
    require(isinstance(constructor.value, ast.Name) and constructor.value.id == "hashlib")
    algorithm = constructor.attr
    require(algorithm in VECTORS and algorithm in VOCABULARY, "algorithm outside the suite")
    digest = getattr(hashlib, algorithm)(b"abc").hexdigest()
    require(digest == VECTORS[algorithm], "digest vector mismatch")
    return function.name, algorithm


def caller(source):
    """The import a caller states and whether it calls the imported function."""
    require(source.endswith("\n") and source.isascii())
    kinds = []
    for line in source[:-1].split("\n"):
        matches = [kind for kind, pattern in LINES.items() if re.fullmatch(pattern, line)]
        require(len(matches) == 1, "unsupported line")
        kinds.append(matches[0])
    form = FORMS.get(tuple(kinds))
    require(form, "unknown scenario")
    tree = ast.parse(source)
    compile(tree, "<fixture>", "exec")
    require(len(tree.body) == 2)
    statement, assignment = tree.body
    require(isinstance(statement, (ast.Import, ast.ImportFrom)) and len(statement.names) == 1)
    binding = statement.names[0]
    if isinstance(statement, ast.Import):
        require(binding.asname is None)
        module, function, bound = binding.name, None, None
    else:
        require(statement.level == 0)
        module, function = statement.module, binding.name
        bound = binding.asname or function
    found = {"form": form, "module": module, "alias": binding.asname, "called": False}
    require(isinstance(assignment, ast.Assign) and len(assignment.targets) == 1)
    target, value = assignment.targets[0], assignment.value
    require(isinstance(target, ast.Name) and target.id == "result")
    if isinstance(value, ast.Constant):
        require(value.value is None)
        return {**found, "function": function}
    require(isinstance(value, ast.Call) and len(value.args) == 1 and not value.keywords)
    argument = value.args[0]
    require(isinstance(argument, ast.Constant) and argument.value == b"abc")
    called = value.func
    if isinstance(called, ast.Name):
        require(bound and called.id == bound, "call does not resolve to the import")
    else:
        require(isinstance(called, ast.Attribute) and isinstance(called.value, ast.Name))
        require(
            bound is None and called.value.id == module,
            "call does not resolve to the import",
        )
        function = called.attr
    return {**found, "function": function, "called": True}


def derive(seed, *identity):
    return hashlib.sha256("/".join(map(str, (ID, seed, *identity))).encode()).hexdigest()


def project(seed, directory, files):
    """Resolve one caller against the files beside it and label every file."""
    require("app" in files and len(files) in (2, 3), f"unsupported project {directory}")
    app = caller(files["app"])
    providers = {name: provider(source) for name, source in files.items() if name != "app"}
    # The import path. The module is a sibling file that defines the function.
    require(
        app["module"] in providers,
        f"imported module is not a sibling file {directory}",
    )
    function, algorithm = providers[app["module"]]
    require(
        app["function"] == function,
        f"imported function is not defined by its module {directory}",
    )
    form, group, expected = app["form"], algorithm, [algorithm]
    if len(providers) == 2:
        other = next(found for name, found in providers.items() if name != app["module"])
        require(
            form == "from_import" and other[0] == function and other[1] != algorithm,
            f"a decoy defines the same function for another algorithm {directory}",
        )
        # Either the caller imports its group's provider or the swap moved it.
        form = "decoy_provider"
        if directory != derive(seed, group, form)[:16]:
            form, group = "swapped_provider", other[1]
    require(
        directory == derive(seed, group, form)[:16],
        f"seed or case mismatch {directory}",
    )
    digest = derive(seed, group)
    if len(providers) == 2:
        # The seed fixes which other algorithm the decoy calls.
        index = VOCABULARY.index(group)
        expected = [group, VOCABULARY[(index + 1 + int(digest[32], 16) % 2) % 3]]
        require(
            {algorithm, other[1]} == set(expected),
            f"decoy does not match the seed {directory}",
        )
    # The seed fixes every name. The group's provider and its decoy keep theirs.
    modules = dict(zip(expected, ("m_" + digest[:8], "m_" + digest[8:16])))
    require(
        {found[1]: name for name, found in providers.items()} == modules
        and function == "f_" + digest[16:24]
        and app["alias"] in (None, "g_" + digest[24:32]),
        f"identifier does not match the seed {directory}",
    )
    cases = {
        f"{directory}/app.py": {
            "group": group,
            "form": form,
            "uses": [algorithm] if app["called"] else [],
            "provides": [],
        }
    }
    for name, (_, provided) in providers.items():
        part = ".provider" if name == app["module"] else ".decoy"
        cases[f"{directory}/{name}.py"] = {
            "group": group,
            "form": form + part,
            "uses": [],
            "provides": [provided],
        }
    return cases


def inspect(seed, sources):
    projects = {}
    for path, source in sources.items():
        parts = path.split("/")
        require(len(parts) == 2 and parts[1].endswith(".py"), f"unexpected path {path}")
        projects.setdefault(parts[0], {})[parts[1][:-3]] = source
    cases = {}
    for directory, files in projects.items():
        cases.update(project(seed, directory, files))
    expected = {
        (group, form + part)
        for group in VOCABULARY
        for form, parts in PARTS.items()
        for part in parts
    }
    require(
        len(cases) == len(expected)
        and {(case["group"], case["form"]) for case in cases.values()} == expected,
        "incomplete suite",
    )
    return cases


def pairs(cases):
    """Each pair lists every file of both projects."""
    paths = {(case["group"], case["form"]): path for path, case in cases.items()}
    return [
        {
            "name": change,
            "group": group,
            "paths": [
                paths[group, form + part]
                for form in (start, change)
                for part in PARTS[form]
            ],
        }
        for change, start in PAIRS.items()
        for group in VOCABULARY
    ]
