"""A closed evaluator for a small Python subset. Never execute fixture code."""

import ast
import hashlib
import json
import re
from pathlib import Path

from . import ROLES, USAGE

# SHA-2 of the three ASCII bytes abc, FIPS 180-4 algorithms.
VECTORS = {
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha384": "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
    "8086072ba1e7cc2358baeca134c825a7",
    "sha512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
}


def require(condition, message="unsupported fixture syntax"):
    if not condition:
        raise ValueError(message)


def inspect_source(source: str):
    tree = ast.parse(source)
    compile(tree, "<fixture>", "exec")
    body = list(tree.body)
    module = function = algorithm = None
    if body and isinstance(body[0], (ast.Import, ast.ImportFrom)):
        imp = body.pop(0)
        require(len(imp.names) == 1)
        binding = imp.names[0]
        if isinstance(imp, ast.Import):
            require(binding.name == "hashlib")
            module = binding.asname or binding.name
        else:
            require(
                imp.module == "hashlib" and imp.level == 0 and binding.name in VECTORS
            )
            function = binding.asname or binding.name
            algorithm = binding.name

    require(len(body) in (1, 2))
    assignment = body[-1]
    require(isinstance(assignment, ast.Assign) and len(assignment.targets) == 1)
    target = assignment.targets[0]
    require(isinstance(target, ast.Name) and target.id == "result")
    expr = assignment.value
    parameter = None
    if len(body) == 2:
        wrapper = body[0]
        require(isinstance(wrapper, ast.FunctionDef) and wrapper.name == "compute")
        require(module and module not in {"compute", "data"})
        require(
            not wrapper.decorator_list
            and wrapper.returns is None
            and not getattr(wrapper, "type_params", [])
        )
        require(
            ast.dump(wrapper.args)
            == ast.dump(ast.parse("def f(data): pass").body[0].args)
        )
        require(len(wrapper.body) == 1 and isinstance(wrapper.body[0], ast.Return))
        require(
            ast.dump(expr) == ast.dump(ast.parse("compute(b'abc')", mode="eval").body)
        )
        expr = wrapper.body[0].value
        parameter = "data"
    elif isinstance(expr, ast.Constant):
        require(expr.value is None or isinstance(expr.value, str))
        return []

    require(isinstance(expr, ast.Call) and not expr.args and not expr.keywords)
    require(isinstance(expr.func, ast.Attribute) and expr.func.attr == "hexdigest")
    call = expr.func.value
    require(isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords)
    arg = call.args[0]
    if parameter:
        require(isinstance(arg, ast.Name) and arg.id == parameter)
    else:
        require(isinstance(arg, ast.Constant) and arg.value == b"abc")
    if module:
        require(
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
        )
        require(call.func.value.id == module)
        algorithm = call.func.attr
    else:
        require(isinstance(call.func, ast.Name) and call.func.id == function)
    require(algorithm in VECTORS)
    digest = getattr(hashlib, algorithm)(b"abc").hexdigest()
    require(digest == VECTORS[algorithm], "digest vector mismatch")
    return [algorithm]


def inspect_roles(source):
    # Constrain every byte outside the two names so only the call can vary
    # within a group. Resolve the invocation separately through the AST.
    uses = inspect_source(source)
    match = re.fullmatch(
        r'import hashlib\nresult = hashlib\.(\w+)\(b"abc"\)\.hexdigest\(\)\n'
        r'# hashlib\.(\w+)\(b"abc"\)\.hexdigest\(\)\n',
        source,
        re.ASCII,
    )
    require(match and uses == [match[1]] and match[2] in VECTORS)
    return uses, [match[2]]


def verified_manifest(root: Path):
    manifest = json.loads((root / "manifest.json").read_text())
    suite = manifest["suite"]
    require(suite in (USAGE, ROLES), "unknown suite")
    seed = manifest["seed"]
    require(type(seed) is int, "invalid seed")
    cases = manifest["cases"]
    sources = root / "sources"
    require(set(cases) == {p.name for p in sources.iterdir()}, "source set mismatch")
    forms = VECTORS if suite == ROLES else (
        "direct", "alias", "wrapper", "mixed", "comment", "string", "unused", "removed",
    )
    expected = {(a, f) for a in VECTORS for f in forms}
    require(
        len(cases) == len(expected)
        and {(c["group"], c["form"]) for c in cases.values()} == expected,
        "incomplete suite",
    )
    for path, case in cases.items():
        identity = f"{seed}/{case['group']}/{case['form']}".encode()
        require(
            path == hashlib.sha256(identity).hexdigest()[:16] + ".py",
            "seed or case mismatch",
        )
        file = sources / path
        require(file.is_file() and not file.is_symlink() and path.endswith(".py"), path)
        data = file.read_bytes()
        require(
            hashlib.sha256(data).hexdigest() == case["sha256"], f"changed source {path}"
        )
        source = data.decode("utf-8")
        if suite == ROLES:
            uses, mentions = inspect_roles(source)
            require(
                uses == case["uses"] and mentions == case.get("mentions"),
                f"incorrect truth {path}",
            )
            require(
                uses == [case["form"]] and mentions == [case["group"]],
                f"invalid pair {path}",
            )
            continue
        observed = inspect_source(source)
        require(observed == case["uses"], f"incorrect truth {path}")
        active = case["form"] in {"direct", "alias", "wrapper", "mixed"}
        require(observed == ([case["group"]] if active else []), f"invalid pair {path}")
    return manifest


def verify_suite(root: Path):
    manifest = verified_manifest(root)
    return manifest["suite"], manifest["cases"]


def verify(root: Path):
    return verify_suite(root)[1]
