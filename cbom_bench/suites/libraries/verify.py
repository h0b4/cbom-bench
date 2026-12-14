"""Resolve the closed set of hash calls without loading PyCA or running fixtures."""

import ast
import hashlib
import io
import re
import tokenize

from ...verify import VECTORS, require
from . import ID, VOCABULARY

DIGESTS = {
    **VECTORS,
    "md5": "900150983cd24fb0d6963f7d28e17f72",
    "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
}
PAIRS = {
    "change_library": ("hashlib_call", "pyca_call"),
    "name_as_string": ("hashlib_call", "hashlib_new"),
    "comment_out_hashlib": ("hashlib_call", "hashlib_comment"),
    "comment_out_pyca": ("pyca_call", "pyca_comment"),
}

# Exact layout, including the import, capitalization and final newline.
MODULE = r"import hashlib\n"
HASHES = r"from cryptography\.hazmat\.primitives import hashes\n"
DIRECT = r'result = hashlib\.([a-z0-9]+)\(b"abc"\)\.hexdigest\(\)\n'
CONSTRUCT = r"digest = hashes\.Hash\(hashes\.([A-Z0-9]+)\(\)\)\n"
UPDATE = r'digest\.update\(b"abc"\)\n'
FINALIZE = r"result = digest\.finalize\(\)\.hex\(\)\n"
FORMS = {
    "hashlib_call": MODULE + DIRECT,
    "hashlib_new": MODULE + r'result = hashlib\.new\("([a-z0-9]+)", b"abc"\)\.hexdigest\(\)\n',
    "pyca_call": HASHES + CONSTRUCT + UPDATE + FINALIZE,
    "hashlib_comment": MODULE + "# " + DIRECT + "result = None\n",
    "pyca_comment": (
        HASHES + "# " + CONSTRUCT + "# " + UPDATE + "# " + FINALIZE + "result = None\n"
    ),
}


def resolve(binding, statement):
    """Read the algorithm from the bound constructor or the first new argument."""
    if isinstance(binding, ast.Import):
        require(binding.names[0].name == "hashlib")
        outer = statement.value
        require(isinstance(outer, ast.Call) and outer.func.attr == "hexdigest")
        call = outer.func.value
        require(isinstance(call, ast.Call) and call.func.value.id == "hashlib")
        require(call.args[-1].value == b"abc")
        if call.func.attr == "new":
            require(len(call.args) == 2 and isinstance(call.args[0], ast.Constant))
            return call.args[0].value
        return call.func.attr

    require(isinstance(binding, ast.ImportFrom))
    require(binding.module == "cryptography.hazmat.primitives")
    require(binding.names[0].name == "hashes")
    call = statement.value
    require(isinstance(call, ast.Call) and call.func.value.id == "hashes")
    require(call.func.attr == "Hash" and len(call.args) == 1)
    constructor = call.args[0]
    require(isinstance(constructor, ast.Call) and constructor.func.value.id == "hashes")
    return constructor.func.attr.lower()


def scenario(source):
    for form, pattern in FORMS.items():
        match = re.fullmatch(pattern, source)
        if match:
            break
    else:
        raise ValueError("unsupported library fixture")
    group = match[1].lower()
    require(group in VOCABULARY, "algorithm outside the suite")
    binding, first, *rest = ast.parse(source).body
    comments = [
        token.string[2:]
        for token in tokenize.generate_tokens(io.StringIO(source).readline)
        if token.type == tokenize.COMMENT
    ]
    if comments:
        require(not rest and isinstance(first.value, ast.Constant))
        require(first.value.value is None)
        # Resolve the commented example for pairing only. It is absent from the AST.
        example = ast.parse("\n".join(comments)).body
        require(resolve(binding, example[0]) == group, "wrong commented algorithm")
        return {"group": group, "form": form, "uses": []}

    algorithm = resolve(binding, first)
    require(algorithm == group, "wrong called algorithm")
    digest = hashlib.new(algorithm, b"abc", usedforsecurity=False).hexdigest()
    require(digest == DIGESTS[algorithm], "digest vector mismatch")
    return {"group": group, "form": form, "uses": [algorithm]}


def inspect(seed, sources):
    cases = {}
    for path, source in sources.items():
        case = scenario(source)
        key = f"{ID}/{seed}/{case['group']}/{case['form']}".encode()
        expected = hashlib.sha256(key).hexdigest()[:16] + ".py"
        require(path == expected, f"seed or case mismatch {path}")
        cases[path] = case
    expected_cases = {(group, form) for group in VOCABULARY for form in FORMS}
    actual = {(case["group"], case["form"]) for case in cases.values()}
    require(actual == expected_cases, "incomplete suite")
    return cases


def pairs(cases):
    paths = {(case["group"], case["form"]): path for path, case in cases.items()}
    return [
        {"name": name, "group": group, "paths": [paths[group, a], paths[group, b]]}
        for name, (a, b) in PAIRS.items()
        for group in VOCABULARY
    ]
