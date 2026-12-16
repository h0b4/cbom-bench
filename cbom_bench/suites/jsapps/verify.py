"""Verify CommonJS projects with a closed lexer and a Node workload.

The guard in dialect admits only the suite's statements. It is not a sandbox.
A negative holds only for this dialect, API table and entry point. Key-based
operations take their family from the actual KeyObject. A never-executed
key-based or other indirect call would be undecidable and is rejected.
"""

from collections import defaultdict
from difflib import SequenceMatcher

from ... import apps
from ...verify import require
from . import ENTRY, ID, VOCABULARY, dialect, runtime

pairs = apps.pairs
PROJECTS = 1200
HASHES = {
    "md5": ("md5",), "sha1": ("sha1",), "sha224": ("sha224",), "sha256": ("sha256",),
    "sha384": ("sha384",), "sha512": ("sha512",), "sha3-256": ("sha3_256",),
    "blake2b512": ("blake2b",),
}
CIPHERS = {
    "aes-128-ecb": ("aes", "ecb"), "aes-192-cbc": ("aes", "cbc"),
    "aes-256-ctr": ("aes", "ctr"), "aes-256-gcm": ("aes", "gcm"),
    "des-ede3-cbc": ("tdes", "cbc"), "des-ecb": ("des", "ecb"),
    "des-cbc": ("des", "cbc"), "rc4": ("rc4",), "chacha20-poly1305": ("chacha20",),
}
# Algorithm argument, explicit ids by value, unmentioned primitives.
API = {
    "createHash": (0, HASHES, ()),
    "createHmac": (0, {k: ("hmac", *v) for k, v in HASHES.items()}, ()),
    "createCipheriv": (0, CIPHERS, ()),
    "createDecipheriv": (0, CIPHERS, ()),
    "pbkdf2Sync": (4, {k: ("pbkdf2", *v) for k, v in HASHES.items()}, ("hmac",)),
    "hkdfSync": (0, {k: ("hkdf", *v) for k, v in HASHES.items()}, ("hmac",)),
    "scryptSync": (None, {None: ("scrypt",)}, ("pbkdf2", "hmac", "sha256")),
    "generateKeyPairSync": (0, {k: (k,) for k in ("rsa", "dsa", "ec", "ed25519", "x25519")}, ()),
    "generateKeySync": (0, {"aes": ("aes",), "hmac": ("hmac",)}, ()),
    "createSign": (0, {"RSA-SHA256": ("rsa", "sha256")}, ()),
    "createVerify": (0, {"RSA-SHA256": ("rsa", "sha256")}, ()),
    "createECDH": (0, {"prime256v1": ("ec",)}, ()),
    "sign": (None, {"ed25519": ("ed25519",)}, ("sha512",)),
    "verify": (None, {"ed25519": ("ed25519",)}, ("sha512",)),
    "diffieHellman": (None, {"x25519": ("x25519",)}, ()),
}
# Every whole string some by-name call accepts, with the ids the string itself names.
NAMES = {
    **HASHES, **CIPHERS, **{k: (k,) for k in ("rsa", "dsa", "ec", "ed25519", "x25519", "aes", "hmac")},
    "RSA-SHA256": ("rsa", "sha256"), "prime256v1": ("ec",),
}


def algorithms(method, name):
    require(method in API, f"unsupported method {method}")
    _, values, implied = API[method]
    require(isinstance(name, (str, type(None))) and name in values, f"unsupported {method}({name!r})")
    return values[name], implied


def derive(index, project, events):
    executed, hidden = set(), set()
    evidence = defaultdict(list)
    traits = defaultdict(set)
    code = set().union(*project.tokens.values())
    for event in events:
        stack = event["files"]
        require(stack and ENTRY in stack and set(stack) <= project.tokens.keys(), "invalid stack")
        path = stack[0]
        site = path, event["line"]
        require(site in project.calls, f"unrecognised event at {site}")
        method, literal, expression = project.calls[site]
        require(event["method"] == method and (literal is None or event["name"] == literal),
                f"event disagrees with call at {site}")
        executed.add(site)
        ids, implied = algorithms(method, event["name"])
        hidden.update(implied)
        place = "direct" if path == ENTRY else "chain" if len(set(stack)) >= 3 else "cross-file"
        for key in ids:
            level = None
            if not apps.spells(expression, key):
                level = "flow"
                if key not in project.tokens[path]:
                    level = "flow-cross-file" if key in code else "constructed"
            evidence[key].append((place, level))

    implied_run = hidden.copy()
    for site, (method, literal, _) in project.calls.items():
        if site not in executed:
            require(literal is not None or method == "scryptSync", f"non-literal dead site at {site}")
            ids, implied = algorithms(method, literal)
            hidden.update(implied)
            for key in ids:
                traits[key].add("dead-call")
    for method in project.references:
        ids, implied = algorithms(method, None)
        hidden.update(implied)
        for key in ids:
            if key not in traits:
                traits[key].add("unselected")
    for key, observations in evidence.items():
        traits[key] = apps.easiest(observations)
    present = set(traits)
    possible = set()
    if any(project.calls[site][1] is None and API[project.calls[site][0]][0] is not None for site in executed):
        # Some by-name call takes its name from elsewhere. A string that is exactly a
        # name the API accepts may be one it could be given, and nothing here decides.
        possible = {key for text in project.literals & NAMES.keys() for key in NAMES[text]}
    unknown = {"present": sorted((project.unused | hidden | possible) - present),
               "uses": sorted(implied_run - evidence.keys())}
    for trait, keys in project.words.items():
        for key in keys - present - set(unknown["present"]):
            traits[key].add(trait)
    return apps.check_case({
        "pair": index // 2, "index": index, "group": "node:crypto" if project.library else "none",
        "form": apps.form(traits), "traits": {k: sorted(v) for k, v in traits.items()},
        "present": sorted(present), "uses": sorted(evidence), "unknown": unknown,
    }, VOCABULARY)


def check_twins(left, right):
    require(len(left.keys() ^ right.keys()) <= 1, "twins have different layouts")
    changes = 0
    for path in left.keys() | right.keys():
        a, b = left.get(path, ""), right.get(path, "")
        if a != b:
            diff = SequenceMatcher(None, a.splitlines(), b.splitlines(), autojunk=False)
            changes += sum(max(j - i, n - m) for op, i, j, m, n in diff.get_opcodes() if op != "equal")
    require(1 <= changes <= 4, "twins must differ by one small edit")


def inspect(seed, sources):
    binary = runtime.node()
    # The whole suite, or its first projects when a run was cut to a sample. Twins stay together.
    require(0 < len(sources) <= PROJECTS and len(sources) % 2 == 0, f"expected whole twin pairs, at most {PROJECTS} projects")
    names = [apps.project_name(ID, seed, i) for i in range(len(sources))]
    require(set(names) == set(sources), "incomplete suite or project name mismatch")
    checked = {}
    for name in names:
        try:
            checked[name] = dialect.scan(sources[name])
            for method, literal, _ in checked[name].calls.values():
                if literal is not None:
                    algorithms(method, literal)
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error
    for a, b in zip(names[::2], names[1::2]):
        check_twins(sources[a], sources[b])
    traces = runtime.run(binary, sources, {method: row[0] for method, row in API.items()})
    cases = {}
    for index, name in enumerate(names):
        try:
            cases[name] = derive(index, checked[name], traces[name])
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error
    return cases
