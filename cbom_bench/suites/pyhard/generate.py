"""Generate applications whose answers depend on what the program computes.

Every project has one hard core: the algorithm that runs is picked by a small
computation, decoded from an encoded name, or guarded by a condition that only
arithmetic settles. A twin changes one literal on one line, and the generator
works out both answers itself in ordinary Python before it writes anything.
"""

import base64
import random
import re

from ... import apps
from ..pyapps.generate import (
    FILLER_CALLS, FILLERS, IDENTIFIER, IDENTIFIER_VALUE, MODULES, NOUNS, PROSE, THEMES, VERBS, Module, function,
)
from ..pyapps.recipes import VARIANTS
from . import ENTRY, ID, PROJECTS

HASHES = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b")
WORDS = ("orders", "ledger", "north", "amber", "copper", "harbour", "meadow", "quartz", "lantern", "orchid",
         "tundra", "walnut", "falcon", "garnet", "island", "juniper")
SHAPES = {
    "rolling": 60, "keyed-mac": 40, "reversed": 30, "hex": 30, "base64": 30, "shifted": 30, "guard": 40,
    "dead-name": 40, "zero-loop": 35, "short-circuit": 35, "early-return": 35, "replaced": 35, "override": 30,
    "reference": 30,
}
assert sum(SHAPES.values()) * 2 == PROJECTS
# Where the table and the call live: (table apart, call outside the entry, a relay between).
LAYOUTS = {"same-entry": (0, 0, 0), "table-apart": (1, 0, 0), "module": (0, 1, 0), "split": (1, 1, 0), "relay": (1, 1, 1)}
DECOYS = ("comment", "string", "identifier", "fake-function")


def rolling(label, start, factor, modulus, size):
    total = start
    for ch in label:
        total = (total * factor + ord(ch)) % modulus
    return total % size


def encode(kind, name):
    if kind == "reversed":
        return name[::-1], "{c}[::-1]", ()
    if kind == "hex":
        return name.encode().hex(), "binascii.unhexlify({c}).decode()", ("import binascii",)
    if kind == "base64":
        return base64.b64encode(name.encode()).decode(), "base64.b64decode({c}).decode()", ("import base64",)
    return "".join(chr(ord(ch) + 1) for ch in name), '"".join(chr(ord(ch) - 1) for ch in {c})', ()


class Core:
    """One hard core for one knob value: its code and what it makes true."""

    def __init__(self):
        self.table, self.engine = [], []
        self.table_imports, self.engine_imports, self.exports = [], ["import hashlib"], []
        self.uses, self.dead, self.unselected, self.names = {}, set(), set(), set()
        self.flows, self.joined = False, False


def core(shape, d, knob):
    """Render the core of a pair for one knob value. ``d`` holds the pair's fixed draws."""
    c = Core()
    names, fn, pick, const, table = d["names"], d["fn"], d["pick"], d["const"], d["table"]
    if shape in ("rolling", "keyed-mac"):
        index = rolling(d["label"], knob, d["factor"], d["modulus"], len(names))
        c.table = [
            f"{table} = ({', '.join(repr(n) for n in names)})".replace("'", '"'),
            function(pick, "label", [
                f"total = {knob}", "for ch in label:", f"    total = (total * {d['factor']} + ord(ch)) % {d['modulus']}",
                f"return {table}[total % len({table})]",
            ]),
        ]
        c.exports = [pick]
        chosen = f'{pick}("{d["label"]}")'
        if shape == "rolling":
            c.engine = [function(fn, "data", [f"return hashlib.new({chosen}, data).hexdigest()"])]
        else:
            c.engine_imports = ["import hmac"]
            c.engine = [function(fn, "data", [f'return hmac.new(b"{d["label"]}-key", data, {chosen}).hexdigest()'])]
            c.uses["hmac"] = None
        c.uses[names[index]] = "name"
        c.names, c.flows = set(names), True
    elif shape in ("reversed", "hex", "base64", "shifted"):
        text, decode, imports = encode(shape, knob)
        c.table_imports = list(imports)
        c.table = [
            f'{const} = "{text}"',
            f"{table} = ({', '.join(repr(n) for n in d['spare'])})".replace("'", '"'),
            function(pick, "", [f"return {decode.format(c=const)}"]),
        ]
        c.exports = [pick]
        c.engine = [function(fn, "data", [f"return hashlib.new({pick}(), data).hexdigest()"])]
        c.uses[knob] = "built"
        c.names, c.flows = set(d["spare"]), True
    elif shape in ("guard", "dead-name"):
        limit, other = (knob, names[1]) if shape == "guard" else (d["limit"], knob)
        taken = len(d["label"]) * 3 % limit == d["rest"]
        c.table = [f'{const} = "{d["label"]}"', f"{table} = {limit}"]
        c.exports = [const, table]
        c.engine = [function(fn, "data", [
            f"if len({const}) * 3 % {table} == {d['rest']}:", f"    return hashlib.{names[0]}(data).hexdigest()",
            f"return hashlib.{other}(data).hexdigest()",
        ])]
        c.uses[names[0] if taken else other] = None
        c.dead.add(other if taken else names[0])
    elif shape in ("zero-loop", "short-circuit", "early-return"):
        c.table = [f"{table} = {knob}"]
        c.exports = [table]
        call = f"hashlib.{names[0]}(data).hexdigest()"
        if shape == "zero-loop":
            runs = knob - d["rest"] > 0
            body = ["marks = []", f"for _ in range({table} - {d['rest']}):", f"    marks.append({call})", "return len(marks)"]
        elif shape == "short-circuit":
            runs = knob % d["rest"] == 0
            body = ["marks = []", f"ready = {table} % {d['rest']} == 0", f"ready and marks.append({call})", "return len(marks)"]
        else:
            runs = bool(("a", "b", "c")[knob:])
            body = [f'chunks = ("a", "b", "c")[{table}:]', "if not chunks:", "    return None", f"return {call}"]
        c.engine = [
            function(fn, "data", body),
            function(d["fn2"], "data", [f"return hashlib.{names[1]}(data).hexdigest()"]),
        ]
        c.extra_call = d["fn2"]
        c.uses[names[1]] = None
        if runs:
            c.uses[names[0]] = None
        else:
            c.dead.add(names[0])
    elif shape == "replaced":
        first, second = f"{fn}_first", f"{fn}_second"
        c.joined = True
        c.engine = [
            function(first, "data", [f"return hashlib.{names[0]}(data).hexdigest()"]),
            function(second, "data", [f"return hashlib.{names[1]}(data).hexdigest()"]),
            f'{table} = {{"{d["label"]}": {first}}}\n{table}["{knob}"] = {second}',
            function(fn, "data", [f'return {table}["{d["label"]}"](data)']),
        ]
        winner = names[1] if knob == d["label"] else names[0]
        c.uses[winner] = None
        c.dead.add(names[0] if winner == names[1] else names[1])
    elif shape == "override":
        base, sub = d["class"], "Strict" + d["class"]
        c.joined = True
        c.engine = [
            f"class {base}:\n    def algorithm(self):\n        return \"{names[0]}\"\n\n"
            "    def digest(self, data):\n        return hashlib.new(self.algorithm(), data).hexdigest()",
            f"class {sub}({base}):\n    def algorithm(self):\n        return \"{names[1]}\"",
            f"{table} = ({base}, {sub})",
            function(fn, "data", [f'return {table}[len("{knob}") % 2]().digest(data)']),
        ]
        c.uses[names[len(knob) % 2]] = "name-here"
        c.names, c.flows = set(names[:2]), True
    else:  # reference
        index = (knob * d["factor"] + d["rest"]) % len(names)
        c.table_imports = ["import hashlib"]
        c.table = [f"{table} = ({', '.join('hashlib.' + n for n in names)})", f"{const} = {knob}"]
        c.exports = [table, const]
        c.engine_imports = []
        c.engine = [function(fn, "data", [
            f"return {table}[({const} * {d['factor']} + {d['rest']}) % len({table})](data).hexdigest()",
        ])]
        c.uses[names[index]] = "name"
        c.unselected = set(names) - {names[index]}
    return c


def knobs(shape, d, rng):
    """Values the one edited literal may take. All are at most twelve characters apart."""
    if shape in ("rolling", "keyed-mac", "reference"):
        return rng.sample(range(2, 40), 12)
    if shape in ("reversed", "hex", "base64", "shifted"):
        return [n for n in HASHES if n.startswith("sha") and n != "sha3_256"]
    if shape == "guard":
        return rng.sample(range(3, 12), 6)
    if shape == "dead-name":
        return [n for n in HASHES if n not in d["names"][:1]][:5]
    if shape in ("zero-loop", "short-circuit"):
        return rng.sample(range(2, 10), 6)
    if shape == "early-return":
        return [0, 1, 2, 3, 4]
    if shape == "replaced":
        label = d["label"]
        return rng.sample([label, label[:-1] + ("x" if label[-1] != "x" else "y"), label + "s"], 3)
    return rng.sample(WORDS, 6)  # override: the parity of a word's length


def outcome(c):
    return (tuple(sorted(c.uses)), tuple(sorted(c.dead)), tuple(sorted(c.unselected)))


def draw(seed, number, shape):
    rng = random.Random(f"{ID}/{seed}/{number}")
    size = rng.choice((3, 4, 5, 6)) if shape in ("rolling", "keyed-mac", "reference") else 2
    names = rng.sample(HASHES, size)
    verbs, nouns = rng.sample(VERBS, 6), rng.sample(NOUNS, 6)
    d = {
        "names": names, "spare": rng.sample([n for n in HASHES if not n.startswith("sha") or n == "sha3_256"], 2),
        "fn": f"{verbs[0]}_{nouns[0]}", "fn2": f"{verbs[1]}_{nouns[1]}", "pick": f"{verbs[2]}_{nouns[2]}",
        "relay": f"{verbs[3]}_{nouns[3]}", "second_fn": f"{verbs[4]}_{nouns[4]}",
        "const": rng.choice(("PROFILE", "REGION", "CHANNEL", "TENANT")) + "_" + rng.choice(("CODE", "KEY", "MARK")),
        "table": rng.choice(("CHOICES", "LEVELS", "STAGES", "ROUTES", "PLANS")),
        "class": rng.choice(("Stamper", "Marker", "Sealer", "Tagger")),
        "label": rng.choice(WORDS) + "-" + rng.choice(("v2", "eu", "batch", "night")),
        "factor": rng.choice((3, 5, 7, 11, 13)), "modulus": rng.choice((97, 101, 127, 251)),
        "limit": rng.choice((4, 5, 7)), "rest": rng.choice((1, 2, 3)),
        "theme": rng.randrange(len(THEMES)), "modules": rng.sample(MODULES, 5), "fillers": rng.sample(FILLERS, 3),
    }
    if shape == "dead-name":
        d["rest"] = len(d["label"]) * 3 % d["limit"]  # the first branch always runs
    separable = shape not in ("replaced", "override")
    d["layout"] = rng.choice(sorted(LAYOUTS) if separable else ("same-entry", "module", "relay"))
    values = knobs(shape, d, rng)
    first = values[0]
    base = outcome(core(shape, d, first))
    changed = [v for v in values[1:] if outcome(core(shape, d, v)) != base]
    same = [v for v in values[1:] if outcome(core(shape, d, v)) == base]
    want_same = rng.random() < 0.2
    pool = (same if want_same and same else changed) or same
    d["knobs"] = (first, rng.choice(pool))
    taken = set(HASHES) | {"hmac"}
    d["second"] = None
    if rng.random() < 0.5:
        free = [v for v in VARIANTS if not (set(v.ids) | set(v.implied) | set(v.bound)) & taken]
        family = rng.choice(sorted({v.family for v in free}))
        d["second"] = (rng.choice([v for v in free if v.family == family]), rng.random() < 0.75)
        taken |= set(d["second"][0].ids) | set(d["second"][0].implied) | set(d["second"][0].bound)
    d["decoys"] = []
    for _ in range(rng.choice((1, 1, 2, 2, 3))):
        free = sorted(set(apps.VOCABULARY) - taken)
        algorithm = rng.choice(free)
        taken.add(algorithm)
        d["decoys"].append((rng.choice(DECOYS), algorithm))
    return d


def render(shape, d, knob):
    title, record = THEMES[d["theme"]]
    apart, outside, relayed = LAYOUTS[d["layout"]]
    c = core(shape, d, knob)
    entry = Module(f"{title} entry point.")
    entry.imp("import json")
    modules = {ENTRY: entry}

    def module(slot, doc):
        return modules.setdefault(f"{d['modules'][slot]}.py", Module(f"{title}: {doc}."))

    engine = module(0, "processing") if outside else entry
    table = module(1, "settings") if apart and c.table else engine
    for block in c.table:
        table.add(block)
    table.imp(*c.table_imports)
    engine.imp(*c.engine_imports)
    if table is not engine and c.exports:
        engine.imp(f"from {d['modules'][1]} import {', '.join(c.exports)}")
    for block in c.engine:
        engine.add(block)
    called = [d["fn"], *([c.extra_call] if hasattr(c, "extra_call") else [])]
    place = "direct"
    if outside:
        place = "cross-file"
        source = d["modules"][0]
        if relayed:
            place = "chain"
            relay = module(2, "workflow")
            relay.imp(f"from {source} import {', '.join(called)}")
            wrapped = []
            for index, name in enumerate(called):
                wrapper = d["relay"] + ("" if not index else "_too")
                relay.add(function(wrapper, "data", [f"return {name}(data)"]))
                wrapped.append(wrapper)
            source, called = d["modules"][2], wrapped
        entry.imp(f"from {source} import {', '.join(called)}")
    main = [f"record = {record!r}", "payload = json.dumps(record, sort_keys=True).encode()"]
    helpers = module(3, "helpers")
    for name, parameters, lines in d["fillers"]:
        helpers.add(function(name, parameters, lines))
    filler = d["fillers"][0][0]
    entry.imp(f"from {d['modules'][3]} import {filler}")
    main.append(f"checked = {FILLER_CALLS[filler]}")
    main += [f"result_{index} = {name}(payload)" for index, name in enumerate(called)]

    uses, traits = set(c.uses), {}
    for algorithm, how in c.uses.items():
        level = {
            None: [], "built": ["constructed"], "name-here": ["flow"],
            "name": ["flow" if table is engine else "flow-cross-file"],
        }[how]
        traits[algorithm] = sorted([place, *level])
    present = uses | c.dead | c.unselected
    implied_all, implied_run = set(), set()
    if d["second"]:
        variant, runs = d["second"]
        extra = module(4, "extras")
        extra.imp(*variant.imports)
        extra.add(function(d["second_fn"], "data", variant.body))
        if runs:
            entry.imp(f"from {d['modules'][4]} import {d['second_fn']}")
            main.append(f"extra = {d['second_fn']}(payload)")
            uses |= set(variant.ids)
            implied_run |= set(variant.implied)
        implied_all |= set(variant.implied)
        present |= set(variant.ids)
        for algorithm in variant.ids:
            traits[algorithm] = ["cross-file"] if runs else ["dead-call"]
    for algorithm in c.dead:
        traits[algorithm] = ["dead-call"]
    for algorithm in c.unselected:
        traits[algorithm] = ["unselected"]
    unknown = set(implied_all)
    if c.flows:
        unknown |= c.names
    for slot, (kind, algorithm) in enumerate(d["decoys"]):
        prose = PROSE[algorithm]
        if kind == "comment":
            helpers.add(f"# NOTE: {prose} was retired here after the last review.\n" + function(f"review_{slot}", "", ["return True"]))
            traits[algorithm] = ["comment"]
        elif kind == "string":
            helpers.add(f'NOTICE_{slot} = "Support for {prose} ended with the previous release."')
            traits[algorithm] = ["string"]
        elif kind == "identifier":
            name = IDENTIFIER[algorithm]
            helpers.add(f"{name} = {IDENTIFIER_VALUE.get(algorithm, 'False')}")
            entry.imp(f"from {d['modules'][3]} import {name}")
            main.append(f"print({name})")
            traits[algorithm] = ["identifier"]
        else:
            word = {"tdes": "des3", "ec": "ecdsa"}.get(algorithm, algorithm)
            helpers.imp("import zlib")
            helpers.add(function(word, "data", ["return zlib.crc32(data) & 0xFFFF"]))
            entry.imp(f"from {d['modules'][3]} import {word}")
            main.append(f"bucket_{slot} = {word}(payload)")
            traits[algorithm] = ["fake-api", "identifier"]
    main.append(f'print("{title.lower()} ready")')
    entry.add(function("main", "", main))
    entry.add('if __name__ == "__main__":\n    main()')
    text = "\n".join(module.text() for module in modules.values())
    roots = set(re.findall(r"^\s*(?:import|from)\s+(hashlib|hmac|cryptography|Crypto)\b", text, re.M))
    traits = {algorithm: sorted(labels) for algorithm, labels in sorted(traits.items())}
    intent = {
        "group": "+".join(sorted("pycryptodome" if root == "Crypto" else root for root in roots)) or "none",
        "form": apps.form(traits),
        "present": sorted(present),
        "uses": sorted(uses),
        "unknown": {"present": sorted(unknown - present), "uses": sorted(implied_run - uses)},
        "traits": traits,
    }
    return {path: module.text().encode() for path, module in sorted(modules.items())}, intent


def build(seed):
    order = [shape for shape, count in SHAPES.items() for _ in range(count)]
    random.Random(f"{ID}/{seed}").shuffle(order)
    projects = {}
    for number, shape in enumerate(order):
        d = draw(seed, number, shape)
        for twin, knob in enumerate(d["knobs"]):
            index = 2 * number + twin
            files, intent = render(shape, d, knob)
            projects[apps.project_name(ID, seed, index)] = (files, {**intent, "index": index, "pair": number})
    return projects
