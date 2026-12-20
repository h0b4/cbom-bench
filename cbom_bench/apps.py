"""Project suites: one case is a whole project directory, not one file.

A project is a small application under ``sources/<project>/`` with a fixed
entry point. A scanner reports per file as before. ``adapters.scan`` folds
the rows of a project's files into one row by union, because a bill of
materials answers for the software and not for one file of it.

Two roles are scored for every project and algorithm.

``present``
    Live code refers to the algorithm through a cryptographic API. It calls
    or references an algorithm-specific constructor or descriptor, passes the
    algorithm's literal name to a by-name constructor, or a by-name
    constructor receives the name when the entry point runs. Executed or not.

``uses``
    Running the project's entry point to completion invokes the algorithm.

So ``uses`` is a subset of ``present``. An algorithm that appears only in a
comment, a string that never reaches an API, an identifier or a project's own
look-alike function is in neither. A call inside a function nobody invokes is
present and not used.

A case may leave a decision unscored under ``unknown``. A primitive that a
construction implies and the code never names is unknown, such as the HMAC
inside PBKDF2. So is an algorithm that an unused import binds and nothing
else touches. A claim there is neither rewarded nor penalised.

``traits`` says, for each algorithm a case has something to say about, which
verified property makes it easy or hard. A verifier derives every trait from
the bytes or from the run. A generator must predict the same ones.

Traits of an algorithm the entry point uses: one place, then at most one name
    ``direct``           the executed call sits in the entry file
    ``cross-file``       it sits in another file of the project
    ``chain``            and three or more project files are on its call stack
    ``flow``             the call expression does not spell the algorithm
    ``flow-cross-file``  and no code token in the calling file spells it
    ``constructed``      and no single code token in the project spells it

Traits of an algorithm that is present and not used
    ``dead-call``        a call that names it is never executed
    ``unselected``       its constructor is referenced and never called

Traits of an algorithm that is absent, any that apply
    ``comment``          a comment spells it
    ``string``           a string literal spells it
    ``identifier``       an identifier spells it
    ``fake-api``         a project's own look-alike is declared or called for it

The rules every language's verifier applies
---------------------------------------------
A *code token* is an identifier or a string literal. A comment is not one.
Text *spells* an algorithm when ``named(text)`` contains its id.

An *event* is one executed call of a cryptographic API. It has the ids the
call invokes, the file and line of the call expression and the project files
on the call stack. An API table maps each supported call to its ids, and to
the ids it implies without naming. ``uses`` is the union of the events' ids.

A *literal site* is a call or reference in live code that names its algorithm
on the spot: an algorithm-specific constructor or descriptor, or a by-name
constructor with a string literal. ``present`` is ``uses`` and the ids of every
literal site. A by-name call that is never executed and has no literal makes
the fixture undecidable, and the verifier rejects it.

``unknown`` holds, for both roles, an implied id that nothing verifies, and for
``present`` an id that only an unused import binds. The keyed hash inside a
password-based key derivation is implied however the API spells its own name.
When some executed by-name call takes its name from anything but a string
literal on the spot, a string literal elsewhere in the code that is as a whole
a name the API table accepts, for an algorithm that is otherwise absent, is
unknown for ``present``: it may be a name the call could be given, such as the
entry of a lookup table that this run does not select.

For a used algorithm take every event that invokes it. The name level of an
event is none, ``flow``, ``flow-cross-file`` or ``constructed``, each implying
the one before, and only the strongest that holds is recorded. The place is
``direct``, ``cross-file`` or ``chain``. The traits are those of the easiest
event: least name level first, then least place.

For an absent algorithm that is not unknown, ``fake-api`` holds when the
project declares a function, method, class or module whose name spells it, or
when a call whose callee is not a cryptographic API passes a string literal
argument that as a whole spells exactly that one id.

``form`` is the project's traits in the order of ``TRAITS`` joined by ``+``,
or ``plain`` when it has none. ``group`` names the cryptographic libraries the
project's live code refers to, sorted and joined by ``+``, or ``none``.

Projects come in pairs that differ by one small change. Project ``i`` of ``n``
is the directory ``"p" + sha256(f"{ID}/{seed}/{i}")[:12]``. Projects ``2k`` and
``2k + 1`` are twins, and each case carries ``pair`` as ``k``. A verifier
checks the names against the seed and bounds how far twins may differ.
``pair_name`` labels a pair by what the change did to the answers.
"""

import hashlib
import re

ROLES = ("present", "uses")
VOCABULARY = (
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b",
    "hmac",
    "aes", "des", "tdes", "rc4", "chacha20",
    "ecb", "cbc", "ctr", "gcm",
    "rsa", "dsa", "ec", "ed25519", "x25519",
    "pbkdf2", "scrypt", "hkdf",
)
USED_TRAITS = ("direct", "cross-file", "chain", "flow", "flow-cross-file", "constructed")
LATENT_TRAITS = ("dead-call", "unselected")
ABSENT_TRAITS = ("comment", "string", "identifier", "fake-api")
TRAITS = USED_TRAITS + LATENT_TRAITS + ABSENT_TRAITS
# What a trait means to a reader. Every report uses these words.
TRAIT_TITLES = {
    "direct": "called in the entry file", "cross-file": "called in another file",
    "chain": "three or more files deep", "flow": "name comes from elsewhere in the file",
    "flow-cross-file": "name comes from another file", "constructed": "name is built at run time",
    "dead-call": "call that never runs", "unselected": "constructor stored, never called",
    "comment": "only in a comment", "string": "only in a string",
    "identifier": "only in an identifier", "fake-api": "project's own look-alike",
}

# Spellings that name something else and must not leave a shorter match behind,
# then spellings of one construction that name several ids. Applied in order
# to lower-case text. Each match is blanked before the simple names are read.
_MODES = "ecb|cbc|ctr|gcm"
_COMPOUND = (
    (r"sha[-_]?512[-_/](?:224|256)", ()),
    (r"sha[-_]?3[-_]256", ("sha3_256",)),
    (r"sha[-_]?3(?![0-9])(?:[-_](?:224|384|512))?", ()),
    (r"shake[-_]?(?:128|256)|blake2s|blake3|md[-_]?[24](?![0-9])", ()),
    (r"triple[-_ ]?des|3[-_]?des|des[-_]?3|des[-_]?ede3?|(?<![a-z])tde[sa](?![a-z])", ("tdes",)),
    (r"ecdsa|ecdhe?(?![a-z])|secp\d+[rk]1|prime256v1|nist[-_ ]?p[-_]?\d+", ("ec",)),
    (r"(?<![a-z0-9])p-(?:256|384|521)(?![0-9])", ("ec",)),
    (r"ed[-_]?dsa", ()),
    (r"rsassa|rsaes", ("rsa",)),
)
_AES_MODE = re.compile(rf"(?<![a-z])aes[-_]?(?:128|192|256)?[-_]?({_MODES})(?![a-z])")
_SIMPLE = {
    "md5": r"md[-_]?5(?![0-9])",
    "sha1": r"sha[-_]?1(?![0-9])",
    "sha224": r"sha[-_]?224(?![0-9])",
    "sha256": r"sha[-_]?256(?![0-9])",
    "sha384": r"sha[-_]?384(?![0-9])",
    "sha512": r"sha[-_]?512(?![0-9])",
    "blake2b": r"blake2b",
    "hmac": r"hmac",
    "aes": r"(?<![a-z])aes(?![a-z])",
    "des": r"(?<![a-z0-9])des(?![a-z0-9])",
    "rc4": r"(?<![a-z])a?rc[-_]?4(?![0-9])|arcfour",
    "chacha20": r"chacha[-_]?20",
    "ecb": r"(?<![a-z])ecb(?![a-z])",
    "cbc": r"(?<![a-z])cbc(?![a-z])",
    "ctr": r"(?<![a-z])ctr(?![a-z])",
    "gcm": r"(?<![a-z])gcm(?![a-z])",
    "rsa": r"(?<![a-z])rsa(?![a-z])",
    "dsa": r"(?<![a-z])dsa(?![a-z])",
    "ec": r"(?<![a-z0-9])ec(?![a-z0-9])",
    "ed25519": r"ed[-_]?25519",
    "x25519": r"(?<![a-z])x[-_]?25519",
    "pbkdf2": r"pbkdf[-_]?2",
    "scrypt": r"scrypt",
    "hkdf": r"hkdf",
}
_SIMPLE = {key: re.compile(pattern) for key, pattern in _SIMPLE.items()}
_COMPOUND = tuple((re.compile(pattern), ids) for pattern, ids in _COMPOUND)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _read(text):
    found = set()
    for pattern, ids in _COMPOUND:
        if pattern.search(text):
            found.update(ids)
            text = pattern.sub(" ", text)
    for match in _AES_MODE.finditer(text):
        found.update(("aes", match[1]))
    text = _AES_MODE.sub(" ", text)
    found.update(key for key, pattern in _SIMPLE.items() if pattern.search(text))
    return found


def named(text):
    """The vocabulary ids a piece of text spells, in any common spelling.

    ``SHA256withRSA`` spells sha256 and rsa. ``DESede`` spells tdes and not
    des. ``SHA-512/256`` and ``SHA3-512`` spell nothing in the vocabulary. The
    text is read as written and again with camel case split into words, since
    a compound such as ``HmacSHA256`` hides a boundary that only case shows.
    """
    if not isinstance(text, str):
        raise ValueError(f"unrecognised algorithm {text!r}")
    split = _CAMEL.sub("_", text)
    return _read(text.lower()) | _read(split.lower())


def spells(text, algorithm):
    return algorithm in named(text)


def digest(files):
    """Identify a project by its files. ``files`` maps relative path to digest."""
    lines = "".join(f"{files[path]}  {path}\n" for path in sorted(files))
    return hashlib.sha256(lines.encode()).hexdigest()


def split(files):
    """Group ``project/relative/path`` entries by project directory."""
    projects = {}
    for path, value in files.items():
        project, separator, inside = path.partition("/")
        if not separator or not inside:
            raise ValueError(f"unexpected input {path}")
        projects.setdefault(project, {})[inside] = value
    return projects


def units(package):
    """How a suite groups files into cases: by project, or as its ``split`` says."""
    return getattr(package, "split", split)


def fold(rows, digests, roles, split=split):
    """One row per case: its digest and the union of its files' claims.

    A case is a project directory, or a part of one that a suite's own
    ``split`` names ``<project>/<part>`` with paths inside the project.
    """
    folded = {}
    for case, files in split(digests).items():
        project = case.partition("/")[0]
        row = {"sha256": digest(files)}
        for role in roles:
            row[role] = sorted(
                {claim for inside in files for claim in rows[f"{project}/{inside}"][role]}
            )
        folded[case] = row
    return folded


def source(files):
    """A project's files as one text for a reader, each under its own path."""
    return "".join(
        f"{'=' * 8} {path}\n{text}{'' if text.endswith(chr(10)) else chr(10)}"
        for path, text in sorted(files.items())
    )


def check_case(case, vocabulary, roles=ROLES, traits=TRAITS):
    """The shape every project case must have, whichever language wrote it."""
    allowed = set(traits)
    names = set(vocabulary)

    def ids(value):
        return (
            isinstance(value, list)
            and value == sorted(set(value))
            and set(value) <= names
        )

    if not isinstance(case, dict) or not all(ids(case.get(role)) for role in roles):
        raise ValueError("invalid case")
    unknown, held = case.get("unknown"), case.get("traits")
    if (
        not isinstance(unknown, dict)
        or set(unknown) != set(roles)
        or not all(ids(value) for value in unknown.values())
        or not isinstance(held, dict)
        or not set(held) <= names
        or not all(
            isinstance(value, list) and value and value == sorted(set(value))
            and set(value) <= allowed
            for value in held.values()
        )
        or not isinstance(case.get("group"), str)
        or not isinstance(case.get("form"), str)
    ):
        raise ValueError("invalid case")
    if "uses" in roles and "present" in roles:
        if not set(case["uses"]) <= set(case["present"]):
            raise ValueError("an algorithm in use must be present")
    for role in roles:
        if set(case[role]) & set(unknown[role]):
            raise ValueError("a verified answer cannot also be unknown")
    return case


def breakdown(cases, predictions, role, vocabulary, groups=()):
    """Decisions by trait and exact cases by form, for one role.

    A trait of an algorithm that the role holds counts toward recall. A trait
    of one it does not hold counts toward false claims. Unknowns count nowhere.

    A suite whose cases fall into a few named ``groups``, such as repository
    sizes, gets the same counts for each group, with the projects of the group
    and how many of them had every one of their cases right.
    """
    traits, forms, sized = {}, {}, {}
    for name in groups:
        sized[name] = {"cases": 0, "exact": 0, "tp": 0, "fp": 0, "fn": 0, "traits": {}, "projects": {}}
    for path, case in cases.items():
        skip = set(case.get("unknown", {}).get(role, ()))
        found, truth = set(predictions[path][role]) - skip, set(case[role])
        form = forms.setdefault(case["form"], {"cases": 0, "exact": 0})
        form["cases"] += 1
        form["exact"] += found == truth
        group = sized.get(case["group"]) if groups else None
        if groups and group is None:
            raise ValueError(f"unexpected group {case['group']}")
        if group:
            group["cases"] += 1
            group["exact"] += found == truth
            group["tp"] += len(found & truth)
            group["fp"] += len(found - truth)
            group["fn"] += len(truth - found)
            project = path.partition("/")[0]
            group["projects"][project] = group["projects"].get(project, True) and found == truth
        for algorithm, names in case.get("traits", {}).items():
            if algorithm in skip or algorithm not in vocabulary:
                continue
            for name in names:
                for table in (traits, group["traits"]) if group else (traits,):
                    row = table.setdefault(
                        name, {"positives": 0, "found": 0, "negatives": 0, "claimed": 0}
                    )
                    if algorithm in truth:
                        row["positives"] += 1
                        row["found"] += algorithm in found
                    else:
                        row["negatives"] += 1
                        row["claimed"] += algorithm in found
    result = {"traits": traits, "forms": forms}
    if groups:
        for group in sized.values():
            exact = group.pop("projects")
            group.update(projects=len(exact), projects_exact=sum(exact.values()))
        result["groups"] = sized
    return result


def form(traits):
    """The project's traits in a fixed order, as its form label."""
    held = {name for names in traits.values() for name in names}
    return "+".join(name for name in TRAITS if name in held) or "plain"


def project_name(suite, seed, index):
    return "p" + hashlib.sha256(f"{suite}/{seed}/{index}".encode()).hexdigest()[:12]


def easiest(evidence):
    """Traits of the easiest event among ``(place, name level or None)`` pairs."""
    places = ("direct", "cross-file", "chain")
    levels = (None, "flow", "flow-cross-file", "constructed")
    place, level = min(evidence, key=lambda item: (levels.index(item[1]), places.index(item[0])))
    return sorted([place] + ([level] if level else []))


def pair_name(first, second):
    """What a twin's one change did to the verified answers."""
    a, b = set(first["uses"]), set(second["uses"])
    if a == b:
        return "equivalent" if first["present"] == second["present"] else "latent"
    return "remove" if a < b or b < a else "retarget"


def pairs(cases):
    """Twins by their ``pair`` number, named by the change in their answers."""
    twins = {}
    for path, case in cases.items():
        twins.setdefault(case["pair"], []).append(path)
    result = []
    for number in sorted(twins):
        paths = sorted(twins[number], key=lambda path: cases[path]["index"])
        if len(paths) != 2:
            raise ValueError("incomplete pair")
        first, second = (cases[path] for path in paths)
        result.append(
            {"name": pair_name(first, second), "group": first["group"], "paths": paths}
        )
    return result
