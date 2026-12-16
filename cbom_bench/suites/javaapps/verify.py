"""Derive every case of the Java suite from the bytes and from one run of them.

The verifier never imports the generator. It reads each project in four steps.

1. A strict lexer and a structural pass accept one closed Java dialect and
   reject everything else before anything runs: one type per file under the
   project's own package, imports from an exact allowlist, no qualified JDK
   names, no reflection, processes, threads, clocks, random sources, system
   properties, environment, files or network, no lambdas, method references,
   anonymous or local classes, and no annotation but ``@Override``.
2. Every ``getInstance`` call of the eight JCA services is found lexically. An
   instrumented copy routes each one through a recorder that notes the service,
   the exact algorithm string, the call site and the stack, then delegates.
3. One or a few JVMs compile the original and the instrumented sources of every
   project and run each instrumented ``Main`` twice under a timeout. A project
   that does not compile, throws, hangs or differs between its two runs is a
   broken fixture.
4. ``uses`` comes from the recorded calls, ``present`` adds the calls that name
   their algorithm with a string literal, and a call that never ran and has no
   literal makes the fixture undecidable. Unknowns, traits, form and group
   follow the rules of ``cbom_bench.apps``.

The dialect guard is what makes running the fixtures acceptable. It is not a
sandbox. Verify only suites from a generator you trust, as you would run any
other test suite.

``TABLE`` is closed. A string outside it rejects the fixture. Every negative
answer, an algorithm that is absent or present and not used, holds inside this
dialect and this table and says nothing about other APIs or other code.
"""

import difflib
import os
import re
import shutil
import subprocess
import tempfile
from collections import namedtuple
from functools import lru_cache
from pathlib import Path

from ... import apps
from ...inputs import parse_json
from ...verify import require
from .. import javaapps as suite
from . import ID, ROOT, VOCABULARY
from .driver import DRIVER, PACKAGE, RECORDERS, TRACE

pairs = apps.pairs

SERVICES = {
    "MessageDigest": "java.security.MessageDigest",
    "Mac": "javax.crypto.Mac",
    "Cipher": "javax.crypto.Cipher",
    "KeyGenerator": "javax.crypto.KeyGenerator",
    "KeyPairGenerator": "java.security.KeyPairGenerator",
    "Signature": "java.security.Signature",
    "KeyAgreement": "javax.crypto.KeyAgreement",
    "SecretKeyFactory": "javax.crypto.SecretKeyFactory",
}


def _rows(rows):
    """``"ids | implied"`` for each algorithm string of one service."""
    table = {}
    for name, entry in rows.items():
        ids, _, implied = entry.partition("|")
        table[name] = (frozenset(ids.split()), frozenset(implied.split()))
    return table


# Each supported algorithm string, the ids the call invokes and, after the bar,
# the ids it implies without the code naming them. A Cipher with no mode runs
# ECB. The ECB in an RSA transformation names no mode of operation. OAEP masks
# with SHA-1 unless told otherwise, GCM counts with CTR and Ed25519 hashes with
# SHA-512.
TABLE = {
    "MessageDigest": _rows({
        "MD5": "md5", "SHA-1": "sha1", "SHA1": "sha1", "SHA-224": "sha224",
        "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512",
        "SHA3-256": "sha3_256",
    }),
    "Mac": _rows({
        "HmacMD5": "hmac md5", "HmacSHA1": "hmac sha1", "HmacSHA224": "hmac sha224",
        "HmacSHA256": "hmac sha256", "HmacSHA384": "hmac sha384",
        "HmacSHA512": "hmac sha512", "HmacSHA3-256": "hmac sha3_256",
    }),
    "Cipher": _rows({
        "AES": "aes | ecb", "AES/ECB/PKCS5Padding": "aes ecb",
        "AES/CBC/PKCS5Padding": "aes cbc", "AES/CTR/NoPadding": "aes ctr",
        "AES/GCM/NoPadding": "aes gcm | ctr",
        "DES": "des | ecb", "DES/ECB/PKCS5Padding": "des ecb",
        "DES/CBC/PKCS5Padding": "des cbc",
        "DESede": "tdes | ecb", "DESede/ECB/PKCS5Padding": "tdes ecb",
        "DESede/CBC/PKCS5Padding": "tdes cbc",
        "RC4": "rc4", "ARCFOUR": "rc4",
        "ChaCha20": "chacha20", "ChaCha20-Poly1305": "chacha20",
        "RSA": "rsa | ecb", "RSA/ECB/PKCS1Padding": "rsa | ecb",
        "RSA/ECB/OAEPWithSHA-1AndMGF1Padding": "rsa sha1 | ecb",
        "RSA/ECB/OAEPWithSHA-256AndMGF1Padding": "rsa sha256 | ecb sha1",
    }),
    "KeyGenerator": _rows({
        "AES": "aes", "DES": "des", "DESede": "tdes", "ARCFOUR": "rc4", "RC4": "rc4",
        "ChaCha20": "chacha20", "HmacSHA1": "hmac sha1", "HmacSHA256": "hmac sha256",
        "HmacSHA512": "hmac sha512",
    }),
    "KeyPairGenerator": _rows({
        "RSA": "rsa", "DSA": "dsa", "EC": "ec", "Ed25519": "ed25519", "X25519": "x25519",
    }),
    "Signature": _rows({
        "MD5withRSA": "md5 rsa", "SHA1withRSA": "sha1 rsa", "SHA224withRSA": "sha224 rsa",
        "SHA256withRSA": "sha256 rsa", "SHA384withRSA": "sha384 rsa",
        "SHA512withRSA": "sha512 rsa", "SHA3-256withRSA": "sha3_256 rsa",
        "SHA1withECDSA": "sha1 ec", "SHA224withECDSA": "sha224 ec",
        "SHA256withECDSA": "sha256 ec", "SHA384withECDSA": "sha384 ec",
        "SHA512withECDSA": "sha512 ec", "SHA3-256withECDSA": "sha3_256 ec",
        "SHA1withDSA": "sha1 dsa", "SHA224withDSA": "sha224 dsa",
        "SHA256withDSA": "sha256 dsa", "SHA384withDSA": "sha384 dsa",
        "SHA512withDSA": "sha512 dsa",
        "Ed25519": "ed25519 | sha512",
    }),
    "KeyAgreement": _rows({"ECDH": "ec", "X25519": "x25519"}),
    "SecretKeyFactory": _rows({
        "PBKDF2WithHmacSHA1": "pbkdf2 sha1 | hmac",
        "PBKDF2WithHmacSHA224": "pbkdf2 sha224 | hmac",
        "PBKDF2WithHmacSHA256": "pbkdf2 sha256 | hmac",
        "PBKDF2WithHmacSHA384": "pbkdf2 sha384 | hmac",
        "PBKDF2WithHmacSHA512": "pbkdf2 sha512 | hmac",
    }),
}

# Every class a fixture may import besides its own. Nothing here opens a file,
# a socket, a process, a thread, a clock or another by-name constructor.
IMPORTS = frozenset(SERVICES.values()) | frozenset(
    """
    java.security.GeneralSecurityException java.security.NoSuchAlgorithmException
    java.security.InvalidKeyException java.security.Key java.security.KeyPair
    java.security.PrivateKey java.security.PublicKey
    javax.crypto.SecretKey javax.crypto.spec.SecretKeySpec
    javax.crypto.spec.IvParameterSpec javax.crypto.spec.PBEKeySpec
    java.nio.charset.StandardCharsets java.util.zip.CRC32
    java.util.ArrayList java.util.Arrays java.util.Base64 java.util.Collections
    java.util.HashMap java.util.HexFormat java.util.LinkedHashMap java.util.List
    java.util.Map java.util.TreeMap
    """.split()
)
# Names a project type may not take: it would hide a class the verifier reads.
RESERVED = frozenset(name.rsplit(".", 1)[1] for name in IMPORTS) | frozenset(
    "String Object System Math Integer Long StringBuilder Exception RuntimeException".split()
)
KEYWORDS = frozenset(
    """
    abstract assert boolean break byte case catch char class const continue
    default do double else enum extends final finally float for goto if
    implements import instanceof int interface long native new package private
    protected public return short static strictfp super switch synchronized
    this throw throws transient try void volatile while true false null var
    record
    """.split()
)
REFUSED = frozenset(
    "assert const goto native strictfp synchronized transient volatile record".split()
)
PRIMITIVES = frozenset("boolean byte char double float int long short void".split())
# Reflection, processes, threads, clocks, identity hashes and the recorder.
DENIED = frozenset(
    """
    Runtime Process ProcessBuilder ProcessHandle Thread ThreadGroup ThreadLocal
    InheritableThreadLocal Class ClassLoader ClassValue Module ModuleLayer
    Package SecurityManager Compiler StackWalker StackTraceElement Throwable
    ScopedValue Void getClass forName getenv getProperty exit halt hashCode
    identityHashCode nanoTime currentTimeMillis random wait notify notifyAll finalize
    getStackTrace unwrap getProvider getService getServices newInstance
    """.split()
) | {PACKAGE}
ROOTS = frozenset("java javax jdk sun com org".split())
SYSTEM = (("out", "println"), ("out", "print"), ("arraycopy",))
# By-name JCA calls outside the table. They may never see a string literal.
UNNAMED = frozenset("SecretKeySpec IvParameterSpec PBEKeySpec generateSecret".split())
SUPERTYPES = frozenset(("Exception", "RuntimeException"))
FILES = (2, 6)
# Lines that may differ between twins in the files both have.
DRIFT = 12
TIMEOUT = 20000

Token = namedtuple("Token", "kind text line start end")
Site = namedtuple("Site", "path line service literal names begin end paren")
Unit = namedtuple(
    "Unit",
    "path package name text imports types methods sites lone receivers supers "
    "variables comments strings identifiers",
)

_LEX = re.compile(
    r"(?P<space>[ \n]+)"
    r"|(?P<comment>//[^\n]*|/\*.*?\*/)"
    r'|(?P<string>"(?:[^"\\\n]|\\[\\"\'nt])*")'
    r"|(?P<char>'(?:[^'\\\n]|\\[\\\"'nt])')"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<number>0[xX][0-9a-fA-F]+L?|[0-9]+(?:\.[0-9]+)?[LfFdD]?)"
    r"|(?P<punct>[(){}\[\];,.=<>!~?:+\-*/&|^%@])",
    re.S,
)
_ESCAPE = re.compile(r"\\(.)")
_CLOSE = {"(": ")", "[": "]", "{": "}"}


@lru_cache(maxsize=None)
def named(text):
    return frozenset(apps.named(text))


def spelled(texts):
    found = set()
    for text in texts:
        found |= named(text)
    return found


def lex(text, where):
    """Every token of one file, or a rejection. No tab, no escape javac reads early."""
    require(
        text.isascii() and "\\u" not in text and '"""' not in text
        and "\t" not in text and "\r" not in text,
        f"unsupported Java {where}",
    )
    tokens, position, line = [], 0, 1
    while position < len(text):
        match = _LEX.match(text, position)
        require(match, f"unsupported Java {where}:{line}")
        kind, piece, end = match.lastgroup, match[0], match.end()
        if kind == "word":
            kind = "keyword" if piece in KEYWORDS else "ident"
        following = text[end:end + 1]
        if kind == "number":
            require(not (following.isalnum() or following == "_"), f"unsupported Java {where}:{line}")
        # A comment that never ends would lex as a division and a product.
        require(not (piece == "/" and following == "*"), f"unsupported Java {where}:{line}")
        if kind != "space":
            tokens.append(Token(kind, piece, line, position, end))
        line += piece.count("\n")
        position = end
    return tokens


def value(token):
    """The text a string literal holds."""
    return _ESCAPE.sub(lambda match: {"n": "\n", "t": "\t"}.get(match[1], match[1]), token.text[1:-1])


def analyse(project, path, text):
    """Check one file against the dialect and list what the later steps need."""
    where = f"{project}/{path}"
    tokens = lex(text, where)
    code = [token for token in tokens if token.kind != "comment"]

    def fail(index, why="unsupported Java"):
        line = code[min(index, len(code) - 1)].line if code else 1
        raise ValueError(f"{why} {where}:{line}")

    def at(index, kind, piece=None):
        return (
            0 <= index < len(code)
            and code[index].kind == kind
            and (piece is None or code[index].text == piece)
        )

    def punct(index, piece):
        return at(index, "punct", piece)

    def adjacent(index):
        return code[index].end == code[index + 1].start

    match, open_ = {}, []
    for index, token in enumerate(code):
        if token.kind != "punct":
            continue
        if token.text in _CLOSE:
            open_.append(index)
        elif token.text in ")]}":
            if not open_ or _CLOSE[code[open_[-1]].text] != token.text:
                fail(index)
            match[open_[-1]] = index
            match[index] = open_.pop()
    if open_:
        fail(open_[-1])

    def dotted(index):
        parts = []
        while at(index, "ident"):
            parts.append(code[index].text)
            index += 1
            if not punct(index, "."):
                break
            index += 1
        if not parts or not punct(index, ";"):
            fail(index)
        return ".".join(parts), index + 1

    if not at(0, "keyword", "package"):
        fail(0)
    package, index = dotted(1)
    imports = {}
    while at(index, "keyword", "import"):
        full, index = dotted(index + 1)
        simple = full.rsplit(".", 1)[-1]
        if simple in imports or not (full in IMPORTS or full.startswith(project + ".")):
            fail(index - 1, "import outside the allowlist")
        imports[simple] = full
    body = index
    stem = path.rsplit("/", 1)[-1][: -len(".java")]
    require(
        (package == project or package.startswith(project + "."))
        and path == f"{ROOT}/{package.replace('.', '/')}/{stem}.java",
        f"package does not match the path {where}",
    )

    def arguments(paren):
        """The token runs between the top-level commas of one call."""
        runs, run, index = [], [], paren + 1
        while index < match[paren]:
            token = code[index]
            if token.kind == "punct" and token.text in _CLOSE:
                run.extend(code[index:match[index] + 1])
                index = match[index] + 1
                continue
            if punct(index, ","):
                runs.append(run)
                run = []
            else:
                run.append(token)
            index += 1
        return runs + [run] if run or runs else []

    def generic(paren):
        """Whether ``>`` before a parenthesis closes the type arguments of a call."""
        index, level = paren - 1, 0
        while index >= body:
            token = code[index]
            if punct(index, ">"):
                level += 1
            elif punct(index, "<"):
                level -= 1
                if level == 0:
                    return at(index - 1, "ident")
            elif not (token.kind == "ident" or (token.kind == "punct" and token.text in ",.?[]")):
                return False
            index -= 1
        return False

    types, methods, supers, receivers = [], [], [], []
    calls, declared = set(), set()
    frames, pending, init, header, depth = [], None, False, False, 0
    for index in range(body, len(code)):
        token = code[index]
        kind = frames[-1][0] if frames else "file"
        member = kind != "block" and depth == 0
        if token.kind == "keyword":
            word = token.text
            if word in REFUSED:
                fail(index)
            if word in ("class", "interface", "enum"):
                if not member or init or pending or not at(index + 1, "ident"):
                    fail(index)
                name = code[index + 1].text
                if kind == "file" and (types or name != stem):
                    fail(index, "one type per file, named as the file")
                pending = (word, name)
                types.append(name)
            elif word in ("this", "super") and punct(index + 1, "("):
                calls.add(index + 1)
            elif word in ("extends", "implements"):
                if not pending:
                    fail(index)
                stop = index + 1
                while stop < len(code) and not punct(stop, "{"):
                    if at(stop, "ident"):
                        supers.append(code[stop].text)
                    elif not (punct(stop, ",") or at(stop, "keyword", "implements")):
                        fail(stop)
                    stop += 1
            elif word in ("package", "import"):
                fail(index)
            continue
        if token.kind == "ident":
            if not punct(index + 1, "("):
                continue
            if member and not init:
                before = code[index - 1]
                typed = (
                    before.kind == "ident"
                    or (before.kind == "keyword" and before.text in PRIMITIVES)
                    or (before.kind == "punct" and before.text in ">]")
                )
                if punct(index - 1, "@"):
                    fail(index)
                if typed:
                    methods.append(token.text)
                    header = True
                    declared.add(index + 1)
                elif frames and token.text == frames[-1][1]:
                    header = True
                    declared.add(index + 1)
                elif kind == "enum" and (punct(index - 1, "{") or punct(index - 1, ",")):
                    calls.add(index + 1)
                else:
                    fail(index)
            else:
                calls.add(index + 1)
            continue
        if token.kind != "punct":
            continue
        piece = token.text
        if piece == "(":
            if index not in calls and index not in declared and punct(index - 1, ">"):
                if generic(index):
                    calls.add(index)
            depth += 1
        elif piece == "[":
            depth += 1
        elif piece in ")]":
            depth -= 1
        elif piece == "{":
            if member and pending:
                frames.append(pending)
                pending = None
            elif member and header:
                frames.append(("block", ""))
                header = False
            elif member and (init or at(index - 1, "keyword", "static")):
                frames.append(("block", ""))
            elif not member:
                # A body after ``new T(...)`` would declare an anonymous class.
                if punct(index - 1, ")"):
                    opened = match[index - 1]
                    start = opened - 1
                    if punct(start, ">"):
                        while start > body and not punct(start, "<"):
                            start -= 1
                        start -= 1
                    if at(start, "ident") and at(start - 1, "keyword", "new"):
                        fail(index)
                frames.append(("block", ""))
            else:
                fail(index)
        elif piece == "}":
            if not frames:
                fail(index)
            frames.pop()
        elif piece == ";" and member:
            init = header = False
        elif piece == "=" and member:
            init = True
        elif piece == "@":
            if not at(index + 1, "ident", "Override") or punct(index + 2, "("):
                fail(index)
        elif piece == "-" and punct(index + 1, ">") and adjacent(index):
            # An arrow belongs to a switch label. Anything else is a lambda.
            start = index - 1
            while start >= body and not (code[start].kind == "punct" and code[start].text in ";{}"):
                if punct(start, ">") and punct(start - 1, "-") and adjacent(start - 1):
                    fail(index)
                start -= 1
            if not (at(start + 1, "keyword", "case") or at(start + 1, "keyword", "default")):
                fail(index)
        elif piece == ":" and punct(index + 1, ":") and adjacent(index):
            fail(index)
    require(types and not frames and not pending, f"unsupported Java {where}")

    sites, quiet, variables = [], set(), []
    for index in range(body, len(code)):
        token = code[index]
        if token.kind != "ident":
            continue
        word = token.text
        before = code[index - 1]
        if (
            before.kind == "ident"
            or (before.kind == "keyword" and before.text in PRIMITIVES | {"var"})
            or (before.kind == "punct" and before.text in ">]")
        ) and index + 1 < len(code) and code[index + 1].text in ("=", ";", ",", ")", ":", "["):
            variables.append(word)
        if word in DENIED:
            fail(index, "forbidden name")
        if word in ROOTS and punct(index + 1, "."):
            fail(index, "forbidden qualified name")
        if word == "System":
            tail = []
            step = index + 1
            while punct(step, ".") and at(step + 1, "ident") and len(tail) < 2:
                tail.append(code[step + 1].text)
                step += 2
            if not any(tuple(tail[: len(allowed)]) == allowed for allowed in SYSTEM):
                fail(index, "forbidden name")
        if word == "Map" and punct(index + 1, "."):
            # Map.of and its kin iterate in an order that changes per run.
            fail(index, "forbidden name")
        if word in UNNAMED and punct(index + 1, "("):
            inside = code[index + 2:match[index + 1]]
            if any(part.kind == "string" for part in inside):
                fail(index, "a literal names a key outside the table")
            quiet.add(index + 1)
        if word == "getInstance" and punct(index + 1, "(") and punct(index - 1, ">"):
            # Java accepts receiver.<T>getInstance even for a non-generic method.
            fail(index, "type arguments on getInstance")
        if word == "getInstance" and punct(index + 1, "(") and punct(index - 1, "."):
            if not at(index - 2, "ident") or punct(index - 3, "."):
                fail(index, "getInstance on an expression")
            if code[index - 2].text not in SERVICES:
                receivers.append(code[index - 2].text)
        if word not in SERVICES:
            continue
        if imports.get(word) != SERVICES[word]:
            fail(index, "unresolved JCA class")
        if punct(index + 1, "."):
            if at(index + 2, "ident", "getInstance") and punct(index + 3, "("):
                paren, close = index + 3, match[index + 3]
                runs = arguments(paren)
                if len(runs) != 1 or not runs[0] or code[paren].line != token.line:
                    fail(index, "unsupported getInstance call")
                inside = code[paren + 1:close]
                literal = value(inside[0]) if len(inside) == 1 and inside[0].kind == "string" else None
                names = [word, "getInstance"]
                names += [part.text for part in inside if part.kind == "ident"]
                names += [value(part) for part in inside if part.kind == "string"]
                sites.append(
                    Site(path, token.line, word, literal, tuple(names), token.start,
                         code[index + 2].end, code[paren].end)
                )
                quiet.add(paren)
            elif not (word == "Cipher" and at(index + 2, "ident") and code[index + 2].text.isupper()):
                fail(index, "unsupported use of a JCA class")
        else:
            before = code[index - 1]
            declares = (
                before.kind == "ident"
                or (before.kind == "keyword" and before.text in PRIMITIVES | {"var"})
                or (before.kind == "punct" and before.text in ".>]")
            )
            if not at(index + 1, "ident") or declares:
                fail(index, "unsupported use of a JCA class")

    lone = []
    for paren in sorted(calls - quiet):
        for run in arguments(paren):
            if len(run) == 1 and run[0].kind == "string":
                lone.append(value(run[0]))
    return Unit(
        path=path,
        package=package,
        name=stem,
        text=text,
        imports=imports,
        types=tuple(types),
        methods=tuple(methods),
        sites=tuple(sites),
        lone=tuple(lone),
        receivers=tuple(receivers),
        supers=tuple(supers),
        variables=tuple(variables),
        comments=tuple(token.text for token in tokens if token.kind == "comment"),
        strings=tuple(value(token) for token in code if token.kind == "string"),
        identifiers=tuple(token.text for token in code if token.kind == "ident"),
    )


_MAIN = re.compile(
    r"public\s+static\s+void\s+main\s*\(\s*String\s*\[\s*\]\s+args\s*\)\s*(?:throws\s+Exception\s*)?\{"
)


def read(project, files):
    """Every unit of one project, checked against the rules that span its files."""
    require(
        re.fullmatch(r"p[0-9a-f]{12}", project) and FILES[0] <= len(files) <= FILES[1],
        f"unsupported project {project}",
    )
    units = {path: analyse(project, path, text) for path, text in sorted(files.items())}
    entry = f"{ROOT}/{project}/Main.java"
    require(entry in units, f"no entry point {project}")
    main = units[entry]
    require(
        "main" in main.methods and main.methods.count("main") == 1
        and re.search(r"public\s+final\s+class\s+Main\b", main.text)
        and len(_MAIN.findall(main.text)) == 1,
        f"unsupported entry point {project}",
    )
    owned = {name for unit in units.values() for name in unit.types}
    require(not owned & RESERVED, f"a project type hides a library class {project}")
    for unit in units.values():
        for full in unit.imports.values():
            if full not in IMPORTS:
                target = f"{ROOT}/{full.replace('.', '/')}.java"
                require(target in units, f"import outside the project {project}/{unit.path}")
        # A variable named as a type would take a static call meant for the type.
        require(
            set(unit.supers) <= owned | SUPERTYPES
            and set(unit.receivers) <= owned
            and not set(unit.variables) & owned,
            f"unsupported type use {project}/{unit.path}",
        )
    return units


def traced(unit, numbers):
    """The file with each JCA call routed through the recorder."""
    text = unit.text
    for site in sorted(unit.sites, key=lambda site: site.begin, reverse=True):
        text = (
            text[: site.begin]
            + f"{PACKAGE}.Trace.{RECORDERS[site.service]}"
            + text[site.end:site.paren]
            + f'"{numbers[site]}", '
            + text[site.paren:]
        )
    return text


def jdk():
    """The ``java`` launcher of a JDK, or a refusal that names what to set."""
    homes = [os.environ.get("CBOM_BENCH_JDK"), os.environ.get("JAVA_HOME")]
    compiler = shutil.which("javac")
    if compiler:
        homes.append(str(Path(compiler).resolve().parent.parent))
    for home in homes:
        if home and (Path(home) / "bin" / "javac").is_file() and (Path(home) / "bin" / "java").is_file():
            return str(Path(home) / "bin" / "java")
    raise ValueError(
        f"{ID} cannot be verified here: no JDK found. Set CBOM_BENCH_JDK to a "
        "JDK home of release 17 or later"
    )


def run(projects, numbers):
    """Compile and run every project. Return what the JVMs reported for each."""
    java = jdk()
    names = sorted(projects)
    workers = max(1, min(os.cpu_count() or 1, 8, (len(names) + 23) // 24))
    with tempfile.TemporaryDirectory(prefix="cbom-java-") as temp:
        work = Path(temp)
        (work / "Driver.java").write_text(DRIVER)
        (work / "Trace.java").write_text(TRACE)
        for name in names:
            for path, unit in projects[name].items():
                for kind, text in (("original", unit.text), ("traced", traced(unit, numbers[name]))):
                    file = work / kind / name / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text(text)
        running = []
        for worker in range(workers):
            share = names[worker::workers]
            listing, output = work / f"list-{worker}", work / f"out-{worker}"
            listing.write_text("".join(f"{name}\n" for name in share))
            command = [
                java, "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-Xmx768m",
                "-Duser.language=en", "-Duser.country=US", "-Dfile.encoding=UTF-8",
                "-Djava.awt.headless=true", "-XX:-UsePerfData", str(work / "Driver.java"),
                str(work), str(listing), str(output), str(TIMEOUT),
            ]
            process = subprocess.Popen(
                command, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"},
            )
            running.append((process, output, share))
        results, problem = {}, None
        for process, output, share in running:
            try:
                _, errors = process.communicate(timeout=120 + 2 * TIMEOUT / 1000 + 3 * len(share))
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                problem = "the verifier's JVM did not finish"
            if output.is_file():
                for line in output.read_text().splitlines():
                    row = parse_json(line)
                    if (
                        not isinstance(row, dict) or row.get("project") not in share
                        or row["project"] in results or not isinstance(row.get("events"), list)
                        or not isinstance(row.get("status"), str) or not isinstance(row.get("detail"), str)
                    ):
                        problem = "invalid or duplicate Java driver result"
                        continue
                    results[row["project"]] = row
            if process.returncode != 0 and problem is None:
                problem = errors.decode("utf-8", "replace").strip()[-400:] or "the JVM failed"
    return results, problem


def execute(projects, numbers):
    """The recorded calls of each project, or a refusal that names a broken one."""
    results, problem = run(projects, numbers)
    for name in sorted(projects):
        row = results.get(name)
        if row and row["status"] != "ok":
            raise ValueError(f"broken fixture {name}: {row['status']} {row['detail']}".rstrip())
    require(problem is None and set(results) == set(projects), f"{ID} could not be run: {problem}")
    return {name: results[name]["events"] for name in projects}


def derive(project, units, numbers, rows):
    """One project's case from its tokens and the calls its run recorded."""
    entry = f"{ROOT}/{project}/Main.java"
    by_number = {number: site for site, number in numbers.items()}
    in_file = {path: spelled(unit.identifiers + unit.strings) for path, unit in units.items()}
    in_project = set().union(*in_file.values())
    uses, implied_uses, evidence, executed = set(), set(), {}, set()
    for row in rows:
        site = by_number.get(row["site"])
        require(site is not None and row["made"] is True, f"a JCA call failed {project}")
        require(row["service"] == site.service, f"unexpected call {project}")
        entry_ = TABLE[site.service].get(row["algorithm"])
        require(entry_, f"algorithm outside the table {project}: {row['algorithm']!r}")
        require(
            site.literal is None or site.literal == row["algorithm"],
            f"a literal call ran with another name {project}",
        )
        stack = []
        for frame in row["stack"]:
            name, _, line = frame.rpartition(":")
            if name.startswith(project + "."):
                path = f"{ROOT}/{name.split('$')[0].replace('.', '/')}.java"
                require(path in units, f"unexpected stack {project}")
                stack.append((path, int(line)))
        require(
            stack and stack[0] == (site.path, site.line),
            f"a call ran outside its site {project}",
        )
        executed.add(site)
        ids, implied = entry_
        uses |= ids
        implied_uses |= implied
        place = "direct"
        if site.path != entry:
            place = "chain" if len({path for path, _ in stack}) >= 3 else "cross-file"
        here = spelled(site.names)
        for algorithm in ids:
            level = None
            if algorithm not in here:
                level = "flow"
                if algorithm not in in_file[site.path]:
                    level = "flow-cross-file"
                    if algorithm not in in_project:
                        level = "constructed"
            evidence.setdefault(algorithm, []).append((place, level))
    present, implied_present = set(uses), set(implied_uses)
    for site in numbers:
        if site.literal is None:
            require(site in executed, f"undecidable call {project}/{site.path}:{site.line}")
            continue
        entry_ = TABLE[site.service].get(site.literal)
        require(entry_, f"algorithm outside the table {project}: {site.literal!r}")
        present |= entry_[0]
        implied_present |= entry_[1]
    possible = set()
    if any(site.literal is None for site in executed):
        # Some call takes its name from elsewhere. A string that is exactly a name the
        # JCA accepts may be one it could be given, and nothing here decides.
        held = {text for unit in units.values() for text in unit.strings}
        for table in TABLE.values():
            for name in held & table.keys():
                possible |= table[name][0]
    unknown = {
        "present": sorted((implied_present | possible) - present),
        "uses": sorted(implied_uses - uses),
    }
    comments = spelled(text for unit in units.values() for text in unit.comments)
    strings = spelled(text for unit in units.values() for text in unit.strings)
    identifiers = spelled(text for unit in units.values() for text in unit.identifiers)
    # A type, a method or a package below the project's own names a look-alike.
    declared = spelled(
        name
        for unit in units.values()
        for name in unit.types + unit.methods + tuple(unit.package.split(".")[1:])
    )
    passed = [named(text) for unit in units.values() for text in unit.lone]
    traits = {}
    for algorithm in VOCABULARY:
        if algorithm in uses:
            traits[algorithm] = apps.easiest(evidence[algorithm])
        elif algorithm in present:
            traits[algorithm] = ["dead-call"]
        elif algorithm not in unknown["present"]:
            held = [
                name
                for name, holds in (
                    ("comment", algorithm in comments),
                    ("string", algorithm in strings),
                    ("identifier", algorithm in identifiers),
                    ("fake-api", algorithm in declared or {algorithm} in passed),
                )
                if holds
            ]
            if held:
                traits[algorithm] = sorted(held)
    return {
        "group": "jca" if numbers else "none",
        "form": apps.form(traits),
        "present": sorted(present),
        "uses": sorted(uses),
        "unknown": unknown,
        "traits": traits,
    }


def number(units):
    """Name every call site of a project by its place in path and source order."""
    sites = [site for path in sorted(units) for site in units[path].sites]
    return {site: str(index) for index, site in enumerate(sites)}


def examine(sources):
    """The case of each project, whatever it is called and whatever is beside it."""
    projects = {name: read(name, files) for name, files in sorted(sources.items())}
    numbers = {name: number(units) for name, units in projects.items()}
    events = execute(projects, numbers) if projects else {}
    return {
        name: derive(name, units, numbers[name], events[name])
        for name, units in projects.items()
    }


def drift(first, second, files):
    """Refuse twins that differ by more than one small change."""
    a, b = (
        {path.replace(name, "P"): text.replace(name, "P") for path, text in files[name].items()}
        for name in (first, second)
    )
    require(len(set(a) ^ set(b)) <= 1 and a != b, f"twins do not differ by one change {first}")
    changed = 0
    for path in set(a) & set(b):
        if a[path] == b[path]:
            continue
        left, right = a[path].split("\n"), b[path].split("\n")
        matcher = difflib.SequenceMatcher(None, left, right, autojunk=False)
        changed += sum(
            max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in matcher.get_opcodes() if tag != "equal"
        )
    require(changed <= DRIFT, f"twins drift apart {first} {second}")


def inspect(seed, sources):
    """The whole case table. Names follow the seed and twins stay close.

    The suite is whole, or cut to its first projects when a run was cut to a sample.
    """
    total = len(sources)
    require(0 < total <= suite.PROJECTS and total % 2 == 0, f"expected whole twin pairs, at most {suite.PROJECTS} projects")
    names = [apps.project_name(ID, seed, index) for index in range(total)]
    require(len(set(names)) == total and set(sources) == set(names), "seed or project mismatch")
    for first, second in zip(names[::2], names[1::2]):
        drift(first, second, sources)
    cases = examine(sources)
    for index, name in enumerate(names):
        cases[name].update(pair=index // 2, index=index)
    return cases
