"""Lex and admit whole statements before running a project.

This is a small allowlist, not a sandbox or a parser for general JavaScript.
One import, declaration or statement per line. No escaping in strings, no
computed members except supported[0], no free choice of globals or callees.
Only top-level const bindings can denote crypto or one of its functions.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache

from ... import apps
from ...verify import require
from . import ENTRY

TOKEN = re.compile(
    r"""(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)"""
    r"""|(?P<string>'[^'\\\n]*'|"[^"\\\n]*")"""
    r"""|(?P<template>`[a-z0-9-]+\$\{bits\}`)"""
    r"""|(?P<identifier>[a-zA-Z][a-zA-Z0-9]*)"""
    r"""|(?P<other>[0-9]+|[ .(){},:;=!+%>\[\]]|\n)"""
)
SPELLINGS = lru_cache(maxsize=4096)(apps.named)
ACTION = r"(?:issue|stamp|protect|seal|validate)"
SUBJECT = r"(?:account|session|backup|webhook|artifact|license|message|folder|request|payment)"
UNITS = r"(?:attempts|minutes|blocks|retries|builds|seats|copies|files|seconds|credits)"
LOCAL = r"(?:md5|sha1|sha224|sha256|sha384|sha512)"

# Strings become @ and a template becomes ~. Neither can appear as punctuation.
PLAIN = re.compile("|".join((
    r"@;|}|};|},|return \{|if \(false\) \{",
    rf"const (?:{SUBJECT}|defaults) = \{{",
    rf"(?:action|key|algorithm|prefix): @,|(?:{UNITS}|limit): [0-9]{{1,3}}",
    r"function (?:encode\(item\)|current\(\)|compute\(algorithm, data\)|prepare\(algorithm\)) \{",
    rf"function (?:{ACTION}|legacy)\(data(?:, algorithm(?: = @)?)?\) \{{",
    r"return function run\(data\) \{|class Policy \{|constructor\(option\) \{|apply\(data\) \{",
    r"this\.algorithm = option;|return new Policy\(@\)\.apply\(data\);",
    r"const key = item\.key\.trim\(\)\.toLowerCase\(\);",
    rf"return \[item\.action, key, item\.{UNITS}\]\.join\(@\);",
    r"const data = Buffer\.from\(record\);|const limit = 256;|const size = data\.length;",
    r"const framed = Buffer\.concat\(\[Buffer\.from\(@\), data\]\);|return submit\(framed\);",
    r"(?:if \((?:!(?:key|data\.length|defaults\.limit|receipt|ticket)|size > limit)\) )?throw new Error\(@\);",
    r"const (?:key|iv) = Buffer\.alloc\((?:8|12|16|24|32), [12]\);|const iv = null;",
    r"const body = Buffer\.concat\(\[writer\.update\(data\), writer\.final\(\)\]\);",
    r"reader\.setAuthTag\(writer\.getAuthTag\(\)\);",
    r"const output = Buffer\.concat\(\[reader\.update\(body\), reader\.final\(\)\]\)\.equals\(data\);",
    r"const output = (?:keys\.publicKey\.asymmetricKeyType|secret\.length);",
    r"return (?:defaults|output|data\.length|value\.length % 31);",
    rf"const {ACTION} = (?:prepare\(@\)|compute\.bind\(null, @\));",
    r"const profiles = \{ current: @, archive: @ };|const supported = \[@, @\];",
    r"let algorithm;|switch \(data\.length > 0\) \{|case true: algorithm = @; break;|default: algorithm = @;",
    r"const bits = @;|const algorithm = (?:@|~|@ \+ bits|profiles\.current|settings\.algorithm|supported\[0\]);",
    r"const algorithm = \[@, (?:128|192|256), @\]\.join\(@\);",
    rf"const (?:ticket|receipt) = (?:data\.length|output|{ACTION}\(data(?:, @)?\));",
    rf"module\.exports = (?:{ACTION}|current\(\)|encode\({SUBJECT}\)|\{{ createHash }});",
    r"module\.exports = \{ result: (?:receipt|ticket), size: data\.length(?:, bucket)? };",
    r"console\.log\(@\);|const previous = @;|const vectors = \[\{ name: @, value: @ }\];",
    r"const (?:ecbRate|ctr|desLabel|rsaRegion|md5Column|gcmToken) = 7;",
    rf"function {LOCAL}\(value\) \{{|const shard = {LOCAL}\(data\);",
    r"function createHash\(label\) \{|let sum = label\.length;|update\(data\) \{|digest\(\) \{",
    r"for \(const byte of data\) sum = \(sum \+ byte\) % 65536;",
    r"return this;|return sum\.toString\(16\);",
)))
IMPORT = re.compile(
    rf"const (crypto|checksums|record|settings|submit|{ACTION}|\{{ [a-zA-Z0-9]+: (?:mk|fallback) }}) = require\(@\);"
)
# All expressions below have a single crypto call, with no nested arguments.
CALL = re.compile(
    r"(?P<prefix>const (?:output|bucket|proof|keys|peer|reader|writer|secret) = (?:Buffer\.from\()?|return )?"
    r"(?P<callee>(?:crypto|checksums)\.[a-zA-Z0-9]+|mk)\((?P<args>[^()]*)\)"
    r"(?P<suffix>[^;]*);"
)
ARG = r"(?:@|algorithm|this\.algorithm)"
# Full argument lists and allowed uses of the result.
EXPRESSIONS = {
    "createHash": rf"{ARG}\)(?:\.update\(data\)\.digest\(@\))?",
    "createHmac": rf"{ARG}, @\)\.update\(data\)\.digest\(@\)",
    "createCipheriv": rf"{ARG}, key, iv\)",
    "createDecipheriv": rf"{ARG}, key, iv\)",
    "pbkdf2Sync": rf"data, @, 100, 32, {ARG}\)\.toString\(@\)",
    "hkdfSync": rf"{ARG}, data, @, @, 32\)\)\.toString\(@\)",
    "scryptSync": r"data, @, 32, \{ N: 1024 }\)\.toString\(@\)",
    "generateKeyPairSync": r"@(?:, \{ (?:modulusLength: 1024(?:, divisorLength: 160)?|namedCurve: @) })?\)",
    "generateKeySync": r"@, \{ length: 256 }\)\.symmetricKeySize",
    "createECDH": r"@\)\.generateKeys\(\)\.length",
    "createSign": r"@\)\.update\(data\)\.sign\(keys\.privateKey\)",
    "createVerify": r"@\)\.update\(data\)\.verify\(keys\.publicKey, proof\)",
    "sign": r"null, data, keys\.privateKey\)",
    "verify": r"null, data, keys\.publicKey, proof\)",
    "diffieHellman": r"\{ privateKey: keys\.privateKey, publicKey: peer\.publicKey }\)",
}


def lines(source, words):
    """Yield line numbers, statement shapes, string values and code spellings."""
    require(source.isascii() and len(source) <= 12000 and source.endswith("\n"))
    require(source.count("\n") <= 60, "too many lines")
    require(all(c == "\n" or " " <= c <= "~" for c in source))
    line, pos, code, values, ids = 1, 0, [], [], set()
    while pos < len(source):
        match = TOKEN.match(source, pos)
        require(match, f"bad token on line {line}")
        pos = match.end()
        value, kind = match[0], match.lastgroup
        if value == "\n":
            statement = "".join(code).strip()
            if statement:
                yield line, statement, values, ids
            line, code, values, ids = line + 1, [], [], set()
        elif kind == "comment":
            require(not "".join(code).strip() and source[pos:pos + 1] == "\n")
            words[kind].update(SPELLINGS(value))
            line += value.count("\n")
        else:
            if kind == "template":
                words["identifier"].update(SPELLINGS("bits"))
                kind, value = "string", value[1:-8]
                code.append("~")
            elif kind == "string":
                value = value[1:-1]
                values.append(value)
                code.append("@")
            else:
                code.append(value)
            if kind != "other":
                found = SPELLINGS(value)
                ids.update(found)
                words[kind].update(found)


@dataclass
class Project:
    words: dict = field(default_factory=lambda: defaultdict(set))
    tokens: dict = field(default_factory=dict)
    calls: dict = field(default_factory=dict)
    references: set = field(default_factory=set)
    unused: set = field(default_factory=set)
    literals: set = field(default_factory=set)
    library: bool = False


def fake_arguments(project, values):
    # A whole algorithm name, not a sentence about one.
    for value in values:
        if not any(c.isspace() for c in value) and len(SPELLINGS(value)) == 1:
            project.words["fake-api"].update(SPELLINGS(value))


def scan_file(project, files, path):
    bindings = {}
    tokens = project.tokens[path] = set()
    depth = 0
    for line, code, strings, ids in lines(files[path], project.words):
        tokens.update(ids)
        project.literals.update(strings)
        imported = IMPORT.fullmatch(code)
        called = CALL.fullmatch(code)
        if imported:
            require(depth == 0, "nested require")
            name, target = imported[1], strings[0]
            if target in ("node:crypto", "crypto"):
                project.library = True
                if name.startswith("{"):
                    method, name = name[2:-2].split(": ")
                    require((method, name) in (("createHash", "mk"), ("scryptSync", "fallback")))
                    if name == "fallback":
                        project.unused.add("scrypt")
                    bindings[name] = method
                else:
                    require(name in ("crypto", "checksums"))
                    bindings[name] = "crypto"
            else:
                require(target.startswith("./") and target[2:] + ".js" in files, "forbidden require")
                require(name != "crypto" and not name.startswith("{"))
                if name == "checksums":
                    require(target == "./checksums")
                    bindings[name] = "local"
        elif code == "const mk = crypto.createHash;":
            require(depth == 0 and bindings.get("crypto") == "crypto")
            bindings["mk"] = "createHash"
        elif code == "const alternatives = { slow: crypto.scryptSync };":
            require(bindings.get("crypto") == "crypto")
            project.references.add("scryptSync")
        elif called:
            owner, _, method = called["callee"].partition(".")
            require(owner in bindings, f"unbound API on {path}:{line}")
            method = method or bindings[owner]
            expression = called["args"] + ")" + called["suffix"]
            require(method in EXPRESSIONS and re.fullmatch(EXPRESSIONS[method], expression),
                    f"unsupported call on {path}:{line}")
            require(("Buffer.from(" in (called["prefix"] or "")) == (method == "hkdfSync"))
            if bindings[owner] == "local":
                require(method == "createHash" and called["args"] == "@")
                fake_arguments(project, strings)
            else:
                args = called["args"].split(", ")
                literal = None
                if args[0] == "@":
                    literal = strings[0]
                if method == "pbkdf2Sync" and args[4] == "@":
                    literal = strings[1]
                if method == "generateKeyPairSync" and "namedCurve" in code:
                    require(literal == "ec" and strings[1] == "prime256v1", "unsupported curve")
                # Name evidence stops at the constructor, before e.g. digest(encoding).
                count = called["args"].count("@")
                values = iter(strings[:count])
                arguments = re.sub("@", lambda _: repr(next(values)), called["args"])
                project.calls[path, line] = method, literal, f"{called['callee']}({arguments})"
                fake_arguments(project, strings[count:])
        else:
            require(PLAIN.fullmatch(code), f"unsupported statement on {path}:{line}")
            if code.startswith("function "):
                project.words["fake-api"].update(SPELLINGS(code.split()[1].split("(")[0]))
            elif "(@" in code or ", @)" in code:
                fake_arguments(project, strings)
        depth += code.count("{") - code.count("}")
        require(depth >= 0)
    require(depth == 0)


def scan(files):
    require(2 <= len(files) <= 6 and ENTRY in files, "invalid project layout")
    require(all(re.fullmatch(r"[a-z][a-z0-9]*\.js", path) for path in files), "invalid path")
    project = Project()
    for path in files:
        scan_file(project, files, path)
        project.words["fake-api"].update(SPELLINGS(path[:-3]))
    return project
