"""A closed evaluator for a small Python subset. Never execute fixture code."""

import ast
import hashlib
import re
from pathlib import Path

from . import ROLES, SUITES, USAGE, apps, suites
from .inputs import read_json, source_files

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


_CALL = r'\(b"abc"\)\.hexdigest\(\)\n'
_DIRECT = r"import hashlib\nresult = hashlib\.(?P<a>\w+)" + _CALL
_COMMENT = r"# hashlib\.(?P<{}>\w+)" + _CALL
_SYMBOL = r"(?P<s>f_[0-9a-f]{8})"
# The exact text of each scenario. Usage alone cannot tell a wrapper from a
# direct call, or a control that lost its decoy from one that kept it.
SHAPES = {
    "direct": _DIRECT,
    "alias": rf"from hashlib import (?P<a>\w+) as {_SYMBOL}\nresult = (?P=s)" + _CALL,
    "wrapper": rf"import hashlib as {_SYMBOL}\ndef compute\(data\):\n"
    r"    return (?P=s)\.(?P<a>\w+)\(data\)\.hexdigest\(\)\n"
    r'result = compute\(b"abc"\)\n',
    "comment": _COMMENT.format("a") + r"result = None\n",
    "string": r'result = "hashlib\.(?P<a>\w+)"\n',
    "unused": rf"from hashlib import (?P<a>\w+) as {_SYMBOL}\nresult = None\n",
    "mixed": _DIRECT + _COMMENT.format("d"),
    "removed": r"import hashlib\nresult = None\n",
}


def inspect_form(source, form, group, symbol, decoy):
    """Check the scenario a usage case claims to be, from its bytes alone.

    A removed-call control names no algorithm. Its group is a pairing label.
    The seed fixes the identifier and which other algorithm a decoy names.
    """
    match = re.fullmatch(SHAPES[form], source, re.ASCII)
    require(match, f"source is not a {form} case")
    found = match.groupdict()
    require(found.get("a", group) == group, f"{form} case names another algorithm")
    require(found.get("s", symbol) == symbol, "identifier does not match the seed")
    if form == "mixed":
        require(
            found["d"] in VECTORS and found["d"] != group,
            "decoy must name a different in-scope algorithm",
        )
        require(found["d"] == decoy, "decoy does not match the seed")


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


def verify_registered(root, manifest):
    """Derive the whole case table from the bytes and compare it with the intent."""
    suite, seed, cases = manifest["suite"], manifest["seed"], manifest["cases"]
    package = suites.load(suite)
    files = source_files(root / "sources")
    if getattr(package, "UNIT", "file") == "project":
        return verify_projects(manifest, package, files)
    require(isinstance(cases, dict) and set(cases) == set(files), "source set mismatch")
    for path, data in files.items():
        require(
            isinstance(cases[path], dict)
            and hashlib.sha256(data).hexdigest() == cases[path].get("sha256"),
            f"changed source {path}",
        )
    observed = suites.part(suite, "verify").inspect(
        seed, {path: data.decode("utf-8") for path, data in files.items()}
    )
    require(set(observed) == set(cases), "incomplete suite")
    for path, case in cases.items():
        stated = {key: value for key, value in case.items() if key != "sha256"}
        for role in package.ROLES:
            require(observed[path][role] == stated.get(role), f"incorrect truth {path}")
        require(observed[path] == stated, f"invalid scenario {path}")
    return manifest


def verify_projects(manifest, package, files):
    """Check every project's bytes, then derive its case from them alone."""
    suite, seed, cases = manifest["suite"], manifest["seed"], manifest["cases"]
    extensions = tuple(package.EXTENSIONS)
    require(all(path.endswith(extensions) for path in files), "unexpected input")
    projects = apps.split(files)
    parts = apps.units(package)(files)
    require(isinstance(cases, dict) and set(cases) == set(parts), "source set mismatch")
    for project, inside in parts.items():
        case = cases[project]
        digests = {path: hashlib.sha256(data).hexdigest() for path, data in inside.items()}
        require(
            isinstance(case, dict)
            and case.get("files") == digests
            and case.get("sha256") == apps.digest(digests),
            f"changed source {project}",
        )
    observed = suites.part(suite, "verify").inspect(
        seed,
        {
            project: {path: data.decode("utf-8") for path, data in inside.items()}
            for project, inside in projects.items()
        },
    )
    require(set(observed) == set(cases), "incomplete suite")
    for project, case in cases.items():
        stated = {key: value for key, value in case.items() if key not in ("sha256", "files")}
        apps.check_case(
            observed[project], package.VOCABULARY, package.ROLES, getattr(package, "TRAITS", apps.TRAITS)
        )
        for role in package.ROLES:
            require(observed[project][role] == stated.get(role), f"incorrect truth {project}")
        require(observed[project] == stated, f"invalid scenario {project}")
    return manifest


def verified_manifest(root: Path):
    file, sources = root / "manifest.json", root / "sources"
    require(
        not file.is_symlink() and not sources.is_symlink() and sources.is_dir(),
        "expected a manifest file and a sources directory",
    )
    manifest = read_json(file)
    require(
        isinstance(manifest, dict) and set(manifest) == {"suite", "seed", "cases"},
        "invalid manifest",
    )
    suite = manifest["suite"]
    require(suite in SUITES, "unknown suite")
    seed = manifest["seed"]
    require(type(seed) is int, "invalid seed")
    if suites.load(suite):
        return verify_registered(root, manifest)
    cases = manifest["cases"]
    require(isinstance(cases, dict), "invalid manifest")
    require(set(cases) == {p.name for p in sources.iterdir()}, "source set mismatch")
    fields = {"sha256", "group", "form", "uses"} | ({"mentions"} if suite == ROLES else set())
    require(
        all(isinstance(case, dict) and set(case) == fields for case in cases.values()),
        "invalid case",
    )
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
        key = hashlib.sha256(identity).hexdigest()
        require(path == key[:16] + ".py", "seed or case mismatch")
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
        names = list(VECTORS)
        decoy = names[(names.index(case["group"]) + 1 + int(key[16], 16) % 2) % 3]
        try:
            inspect_form(source, case["form"], case["group"], "f_" + key[17:25], decoy)
        except ValueError as exc:
            raise ValueError(f"invalid scenario {path}: {exc}") from exc
    return manifest


def verify_suite(root: Path):
    manifest = verified_manifest(root)
    return manifest["suite"], manifest["cases"]


def verify(root: Path):
    return verify_suite(root)[1]
