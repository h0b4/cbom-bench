"""Render Python repositories with a statement of intent for each component.

A ladder is drawn once: an application, a chain of dependencies that carries
one cryptographic operation from the entry point to its call, further
operations that a component holds and never runs, look-alikes, and one small
edit for the second twin. The same ladder is then rendered at each size it
reaches, and only the code that does no cryptography grows around it. The
intent states what the verifier must find. Nothing here is read by the verifier.
"""

import random
from copy import copy
from functools import lru_cache

from ... import apps
from ..pyapps.generate import IDENTIFIER, IDENTIFIER_VALUE, PROSE, THEMES, WORD, Module, function, reach
from ..pyapps import recipes
from . import FIRST_PARTY, HEADER, ID, LOCK, REPOSITORIES, SIZES, VENDOR, VOCABULARY, form, place, repository_name


def _runs(variant):
    """The recipe as PyCryptodome accepts it: an elliptic-curve key is exported
    only in a named format. The earlier suites keep the recipe as they froze it."""
    if (variant.family, variant.key) != ("dome-key", "ECC"):
        return variant
    fixed = copy(variant)
    fixed.body = [line.replace("export_key()", 'export_key(format="PEM")') for line in variant.body]
    assert fixed.body != variant.body
    return fixed


VARIANTS = [_runs(variant) for variant in recipes.VARIANTS]
FAMILIES = {}
for _variant in VARIANTS:
    FAMILIES.setdefault(_variant.family, []).append(_variant)

ROUTES = ("literal", "class", "import-time", "name-arg", "name-local", "ref-arg")
# The one edit of the second twin, by the route that allows it.
TWINS = {
    "literal": ("lock", "unreach", "guard", "equivalent", "latent"),
    "class": ("lock", "unreach", "guard", "equivalent", "latent"),
    "import-time": ("lock", "equivalent", "latent"),
    "name-arg": ("config", "equivalent", "latent"),
    "name-local": ("config", "equivalent", "latent"),
    "ref-arg": ("config", "equivalent", "latent"),
}
# Filler dependencies a repository of each size holds, as a range. The ranges
# rise with size, so a larger repository of a ladder holds every one of a smaller.
FILLERS = {10: (0, 1), 100: (6, 9), 1000: (34, 46), 10000: (200, 240)}
STAGES = {10: 2, 100: 8, 1000: 24, 10000: 40}  # filler entry functions main() calls, at most

FRONT = (
    "tide", "quill", "ember", "harbor", "lumen", "cedar", "north", "river", "stone", "amber",
    "maple", "orbit", "pixel", "delta", "nimbus", "copper", "willow", "falcon", "granite", "juniper",
    "meadow", "onyx", "prairie", "quartz", "saffron", "timber", "umber", "violet", "zephyr", "basalt",
    "coral", "dune", "fjord", "glacier", "heron", "indigo", "jasper", "kestrel", "lotus", "mesa",
)
BACK = (
    "wire", "box", "kit", "forge", "works", "lane", "path", "dock", "loom", "mill",
    "yard", "gate", "nest", "port", "deck", "hub", "mint", "vault", "field", "line",
)
MODULES = (
    "storage", "records", "transport", "gateway", "catalog", "ledger", "signals", "workers", "routing",
    "snapshots", "exports", "intake", "billing", "accounts", "delivery", "reports", "tasks", "events",
    "payloads", "inventory", "mailer", "planner", "uploads", "sessions", "adapters", "batching",
    "buffers", "calendar", "channels", "cleanup", "clients", "columns", "compat", "context",
    "cursors", "defaults", "diffing", "drafts", "emitters", "envelopes", "fields", "filters", "fixtures",
    "formats", "frames", "grouping", "handlers", "headers", "helpers", "history", "hooks", "indexes",
    "layout", "limits", "listing", "loaders", "locale", "lookup", "mapping", "markers", "merging",
    "metrics", "naming", "nodes", "notices", "options", "ordering", "outline", "paging", "parsing",
    "pathing", "pending", "pipeline", "plans", "pooling", "presets", "probes", "profiles", "queues",
    "quotas", "ranges", "readers", "registry", "renders", "replies", "retries", "rollup", "rules",
    "sampling", "scaling", "schema", "scopes", "shaping", "sinks", "slots", "sorting", "sources",
    "spans", "stages", "states", "streams", "summary", "tables", "tagging", "targets", "timers",
    "tracing", "trimming", "units", "views", "walkers", "windows", "writers", "zones",
)
PACKAGES = ("core", "internal", "util", "model", "ext", "runtime", "support", "shared", "backend", "domain")
VERBS = (
    "seal", "stamp", "protect", "fingerprint", "summarise", "prepare", "finalise", "register", "mark",
    "wrap", "attest", "pack", "commit", "close", "build", "collect", "compute", "expand", "fetch",
    "flatten", "gather", "group", "join", "limit", "load", "measure", "merge", "normalise", "order",
    "parse", "pick", "plan", "rank", "read", "render", "resolve", "scale", "score", "select", "shape",
    "slice", "sort", "split", "tally", "trim", "weigh",
)
NOUNS = (
    "payload", "record", "batch", "message", "document", "upload", "request", "snapshot", "ticket",
    "invoice", "parcel", "frame", "envelope", "report", "rows", "cells", "lines", "labels", "totals",
    "fields", "groups", "pages", "slots", "spans", "steps", "tags", "terms", "units", "values",
    "weights", "windows", "zones", "paths", "names", "marks", "ranks", "costs", "rates", "sizes",
)
CLASSES = (
    "Sealer", "Stamper", "Guard", "Recorder", "Packer", "Notary", "Courier", "Keeper", "Planner",
    "Sorter", "Mapper", "Reader", "Shaper", "Tracker", "Binder", "Marshal",
)
CONSTANTS = ("PROFILE", "METHOD", "SCHEME", "VARIANT", "PRESET", "CHOICE", "POLICY", "FLAVOUR")
FLAGS = ("ENABLED", "ACTIVE", "STRICT", "SIGNING", "TRACKED", "PUBLISHED")
# Names a function body may use for its own values. No module or function is called one of these.
LOCALS = {
    "text", "items", "table", "words", "count", "value", "total", "index", "part", "key", "found",
    "result", "size", "low", "high", "width", "left", "right", "extra", "first", "second", "keeper",
    "data", "scheme", "digest", "payload", "record", "outcome", "checks", "label", "self",
}
RESERVED = {"app", "main", "deps", "json", "os", "sys", "hashlib", "hmac", "secrets", "time", "zlib"}
PHRASES = (
    "kept small on purpose", "shared by the batch jobs", "see the operations notes",
    "order matters for the nightly run", "callers pass plain values", "no state is kept between calls",
    "used by the import path", "matches what the dashboard shows", "limits come from the service plan",
    "values are rounded down", "empty input is allowed", "safe to call more than once",
)
SAMPLES = {
    "text": ('"weekly summary"', '"north-7/batch"', '"ready to send"', '"draft plan two"', '"a/b/c"'),
    "count": ("3", "12", "40", "7", "1"),
    "numbers": ("[4, 8, 15]", "[2, 3, 5, 7, 11]", "[10, 20]", "[1]", "[6, 6, 9, 30]"),
    "words": ('["new", "hot"]', '["alpha", "beta", "gamma"]', '["open"]', '["left", "right", "centre"]'),
    "table": ('{"open": 3, "held": 1}', '{"north": 12, "south": 9, "east": 4}', '{"draft": 0}'),
}


def _leaves():
    """Small functions that do no cryptography: parameters, what they return and a body."""
    return (
        ((("text", "text"),), "text", lambda r: ['return text.strip().lower().replace(" ", "%s")' % r.choice("-_.")]),
        ((("text", "text"),), "count", lambda r: ["return len(text.split())"]),
        ((("items", "numbers"),), "count", lambda r: ["total = 0", "for value in items:", "    total += value", "return total"]),
        ((("items", "numbers"), ("size", "count")), "numbers",
         lambda r: ["return [value for value in items if value % max(1, size) == 0]"]),
        ((("items", "numbers"),), "numbers", lambda r: ["return sorted(set(items))"]),
        ((("count", "count"),), "count", lambda r: [f"return min({r.choice((30, 60, 120, 300))}, 2 ** min(count, 10))"]),
        ((("words", "words"),), "text", lambda r: ['return "%s".join(sorted(words))' % r.choice((", ", "/", " | "))]),
        ((("table", "table"),), "count", lambda r: ["return sum(table.values())"]),
        ((("table", "table"), ("key", "text")), "count", lambda r: ["return table.get(key, 0)"]),
        ((("words", "words"),), "table", lambda r: ["return {part: len(part) for part in words}"]),
        ((("text", "text"), ("width", "count")), "text", lambda r: ["return text[:width]"]),
        ((("items", "numbers"),), "count", lambda r: ["return max(items) if items else 0"]),
        ((("value", "count"), ("low", "count"), ("high", "count")), "count", lambda r: ["return max(low, min(high, value))"]),
        ((("text", "text"),), "words", lambda r: ['return [part for part in text.split("%s") if part]' % r.choice("/- ")]),
        ((("items", "numbers"),), "table", lambda r: [
            "found = {}", "for value in items:", f"    key = str(value % {r.choice((2, 3, 5, 10))})",
            "    found[key] = found.get(key, 0) + 1", "return found"]),
        ((("count", "count"),), "numbers", lambda r: [f"return list(range(count % {r.choice((4, 6, 9))}))"]),
        ((("text", "text"),), "text", lambda r: ['return f"{text}:{len(text)}"']),
        ((("words", "words"),), "count", lambda r: [
            "total = 0", "for part in words:", f"    if len(part) > {r.choice((2, 3, 4))}:", "        total += 1", "return total"]),
        ((("table", "table"),), "words", lambda r: ["return sorted(table)"]),
        ((("left", "count"), ("right", "count")), "count",
         lambda r: [f"return (left * {r.choice((7, 13, 31))} + right) % {r.choice((997, 4099, 9973))}"]),
        ((("items", "numbers"),), "count", lambda r: ["return sum(items) // max(1, len(items))"]),
        ((("words", "words"),), "words", lambda r: ["return [part.upper() for part in words if part]"]),
        ((("text", "text"),), "count", lambda r: ['return text.count("%s")' % r.choice("aeo/")]),
        ((("items", "numbers"), ("extra", "numbers")), "numbers",
         lambda r: ["return [left + right for left, right in zip(items, extra)]"]),
        ((("table", "table"),), "table",
         lambda r: ["return {key: value * %d for key, value in table.items()}" % r.choice((2, 3, 10))]),
        ((("text", "text"),), "text", lambda r: [
            "value = text", f"while len(value) < {r.choice((6, 9, 12))}:", '    value = value + "%s"' % r.choice(".-_"), "return value"]),
        ((("count", "count"),), "text", lambda r: ['return "%s-%d" % ("{}", count)'.format(r.choice(("batch", "page", "step")))]),
        ((("words", "words"), ("key", "text")), "count", lambda r: ["return 1 if key in words else 0"]),
    )


LEAVES = _leaves()
for _word in (*FRONT, *BACK, *MODULES, *PACKAGES, *VERBS, *NOUNS, *CLASSES, *CONSTANTS, *FLAGS, *LOCALS, *PHRASES):
    assert not apps.named(_word), _word
for _values in SAMPLES.values():
    assert not any(apps.named(value) for value in _values)
assert not (set(MODULES) | set(PACKAGES)) & (LOCALS | RESERVED) and not set(MODULES) & set(PACKAGES)


class Component:
    """The files of one component and what the generator intends it to hold."""

    def __init__(self, key, package):
        self.key, self.package = key, package
        self.root = "" if key == FIRST_PARTY else key + "/"
        self.modules = {}  # path inside the repository -> Module or text
        self.uses, self.latent, self.decoys = {}, {}, {}
        self.implied_run, self.implied_all, self.exact, self.blocked = set(), set(), set(), set()

    def module(self, inside, doc):
        """A module by its path under the component's import root."""
        path = self.root + inside
        if path not in self.modules:
            self.modules[path] = Module(doc)
        return self.modules[path]

    def block(self, *variants):
        for variant in variants:
            self.blocked |= reach(variant)

    def use(self, variant, depth, level=None):
        for algorithm in variant.fixed:
            self.uses[algorithm] = (depth, None)
        for algorithm in variant.var:
            self.uses[algorithm] = (depth, level)
        self.implied_run.update(variant.implied)
        self.implied_all.update(variant.implied)

    def hold(self, variant, trait, only=None):
        for algorithm in only or variant.ids:
            self.latent[algorithm] = trait
        self.implied_all.update(variant.implied)

    def decoy(self, algorithm, *traits):
        self.decoys.setdefault(algorithm, set()).update(traits)

    def intent(self, group, flows):
        uses = set(self.uses)
        present = uses | set(self.latent)
        unknown = {
            "present": sorted((self.implied_all | (self.exact if flows else set())) - present),
            "uses": sorted(self.implied_run - uses),
        }
        traits = {}
        for algorithm in sorted(uses):
            depth, level = self.uses[algorithm]
            traits[algorithm] = sorted([f"depth-{depth}"] + ([level] if level else []))
        for algorithm in sorted(present - uses):
            traits[algorithm] = [self.latent[algorithm]]
        for algorithm in sorted(self.decoys):
            if algorithm not in present and algorithm not in unknown["present"]:
                traits[algorithm] = sorted(self.decoys[algorithm])
        return {
            "group": group,
            "form": form(traits),
            "present": sorted(present),
            "uses": sorted(uses),
            "unknown": unknown,
            "traits": traits,
        }


def body(variant, mode="body", expression=None):
    """The import lines and the statements of one operation."""
    if mode == "body":
        return variant.imports, variant.body
    imports, lines = variant.byname if mode == "byname" else variant.ref
    key = "name" if mode == "byname" else "ref"
    return imports, [line.format(**{key: expression}) for line in lines]


def free(pool, taken, rng):
    """A variant that shares no algorithm with what its component already has."""
    choices = [variant for variant in pool if not reach(variant) & taken]
    return rng.choice(choices)


def other(variant, taken, rng):
    """The same operation with another algorithm, for a twin that swaps one name."""
    choices = [
        v for v in FAMILIES[variant.family]
        if v.key != variant.key and not reach(v) & (taken - reach(variant)) and set(v.var) != set(variant.var)
    ]
    return rng.choice(choices)


def depths(seed):
    order = list(range(6))
    random.Random(f"{ID}/{seed}/depths").shuffle(order)
    return order


@lru_cache(maxsize=64)
def draw(seed, ladder):
    """Every choice of one ladder, made before any size or twin is rendered."""
    rng = random.Random(f"{ID}/{seed}/ladder/{ladder}")
    routes = list(ROUTES)
    random.Random(f"{ID}/{seed}/routes").shuffle(routes)
    # A Latin square: any six ladders in a row cover every depth and every route.
    depth = depths(seed)[ladder % 6]
    route = routes[(ladder % 6 + ladder // 6) % 6]
    names = [front + back for front in FRONT for back in BACK]
    names = [name for name in names if not apps.named(name) and name not in RESERVED | LOCALS]
    rng.shuffle(names)
    names = iter(names)
    verbs, nouns = rng.sample(VERBS, len(VERBS)), rng.sample(NOUNS, len(NOUNS))
    functions = iter([f"{verb}_{noun}" for verb, noun in zip(verbs, nouns)])

    def version():
        parts = [rng.randint(0, 6), rng.randint(0, 14)] + ([rng.randint(0, 9)] if rng.random() < 0.5 else [])
        return ".".join(map(str, parts))

    def dependency():
        return {"name": next(names), "version": version(), "function": next(functions), "style": rng.randrange(3)}

    spec = {
        "ladder": ladder, "depth": depth, "route": route, "theme": rng.randrange(len(THEMES)),
        "chain": [dependency() for _ in range(depth)],
        "stage": next(functions), "class": rng.choice(CLASSES), "constant": rng.choice(CONSTANTS),
        "flag": rng.choice(FLAGS), "import": rng.randrange(2), "helper": next(functions),
    }
    twins = TWINS[route]
    spec["twin"] = twin = twins[(ladder // 6 + ladder) % len(twins)]
    slots = 7 - depth  # files a ten-file repository still has room for
    leaf = "leaf" if depth else "app"
    taken = {"app": set(), "leaf": set()}

    pool = VARIANTS
    if route in ("name-arg", "name-local"):
        pool = [variant for variant in VARIANTS if variant.byname]
    elif route == "ref-arg":
        pool = FAMILIES["hashlib"]
    spec["primary"] = primary = rng.choice(pool)
    taken[leaf] |= reach(primary)
    if route == "ref-arg":
        taken["app"] |= reach(primary)
    if twin == "config":
        spec["alternative"] = alternative = other(primary, taken[leaf] | taken["app"], rng)
        taken[leaf] |= reach(alternative)
        taken["app"] |= reach(alternative)

    # An older or newer release of the dependency that makes the call, left out of the lock.
    spec["release"] = None
    if depth and route in ("literal", "class", "import-time") and (twin == "lock" or (slots > 1 and rng.random() < 0.5)):
        choices = FAMILIES["hashlib"] if twin == "latent" and rng.random() < 0.4 else VARIANTS
        choices = [v for v in choices if set(v.ids) != set(primary.ids)]
        spec["release"] = {"version": version(), "variant": rng.choice(choices)}
        while spec["release"]["version"] == spec["chain"][-1]["version"]:
            spec["release"]["version"] = version()
        slots -= 1
    elif twin == "lock":
        # A call in first-party code has no release to swap. Its twin leaves the call out.
        spec["twin"] = twin = "unreach" if route != "import-time" else "equivalent"

    spec["unloaded"] = None
    if slots > 0 and rng.random() < 0.55:
        spec["unloaded"] = {**dependency(), "variant": rng.choice(VARIANTS)}
        slots -= 1
    spec["side"] = None
    if slots > 0 and rng.random() < 0.45:
        spec["side"] = {**dependency(), "variant": rng.choice(VARIANTS), "stage": next(functions)}
        slots -= 1
    spec["first"] = None
    if depth and rng.random() < 0.35:
        variant = free(VARIANTS, taken["app"], rng)
        spec["first"] = {"function": next(functions), "variant": variant}
        taken["app"] |= reach(variant)
    # A function nobody calls, in a component that is loaded.
    spec["dead"] = None
    if rng.random() < 0.6 or twin == "latent":
        where = rng.choice(["app", "leaf"] + (["link"] if depth > 1 else []))
        if where == "leaf" and not depth:
            where = "app"
        variant = free(FAMILIES["hashlib"] if twin == "latent" else VARIANTS, taken.get(where, set()), rng)
        spec["dead"] = {"where": where, "function": next(functions), "variant": variant}
        taken.setdefault(where, set()).update(reach(variant))
    if twin == "latent":
        # Change one algorithm that nothing runs: in dead code, or in a dependency that is never loaded.
        targets = ["dead"]
        for name in ("unloaded", "release"):
            if spec[name] and spec[name]["variant"].family == "hashlib":
                targets.append(name)
        spec["latent"] = target = rng.choice(targets)
        was = spec[target]["variant"]
        blocked = taken.get(spec["dead"]["where"], set()) if target == "dead" else reach(was)
        spec[target]["alternative"] = other(was, blocked, rng)

    spec["decoys"] = [
        (rng.choice(["app", "leaf", "link"]), rng.choice(DECOYS), rng.randrange(len(VOCABULARY)), index)
        for index in range(rng.randint(1, 3))
    ]
    spec["helpers"] = [(rng.randrange(len(LEAVES)), rng.randrange(1 << 30)) for _ in range(8)]
    # Dependencies that do no cryptography, in the order sizes take them.
    fillers, live = [], []
    for index in range(FILLERS[SIZES[-1][0]][1]):
        roll = rng.random()
        if live and roll < 0.12:
            entry = {"name": rng.choice(live), "version": version(), "status": "old"}
            while any(f["name"] == entry["name"] and f["version"] == entry["version"] for f in fillers):
                entry["version"] = version()
        else:
            entry = {"name": next(names), "version": version(), "status": "idle" if index and roll < 0.3 else "live"}
            if entry["status"] == "live":
                live.append(entry["name"])
        fillers.append(entry)
    spec["fillers"] = fillers
    spec["counts"] = {size: rng.randint(*FILLERS[size]) for size, _ in SIZES}
    return spec


DECOYS = ("comment", "string", "docstring", "identifier", "fake-function", "fake-name")


def decoy(component, module, kind, algorithm, slot):
    """One look-alike for an algorithm the component neither holds nor leaves unknown."""
    prose, word = PROSE[algorithm], WORD[algorithm]
    if kind == "comment":
        note = (
            f"# NOTE: {prose} was retired here after the last review.",
            f"# TODO: confirm nothing upstream still expects {prose}.",
            f"# Older clients still ask for {prose}. They get an error.",
        )[slot % 3]
        module.add(note + "\n" + function(f"review_{slot}", "", ["return True"]))
        component.decoy(algorithm, "comment")
    elif kind == "string":
        module.add(f'NOTICE_{slot} = "Support for {prose} ended with the previous release."')
        component.decoy(algorithm, "string")
    elif kind == "docstring":
        module.add(function(
            f"describe_{slot}", "", ['return "see the migration guide"'], doc=f"Explain why {prose} is no longer offered.",
        ))
        component.decoy(algorithm, "string")
    elif kind == "identifier":
        module.add(f"{IDENTIFIER[algorithm]} = {IDENTIFIER_VALUE.get(algorithm, 'False')}")
        component.decoy(algorithm, "identifier")
    elif kind == "fake-function":
        module.imp("import zlib")
        name = f"{word}_{NOUNS[slot % len(NOUNS)]}"
        assert apps.named(name) == {algorithm}, name
        module.add(function(name, "data", ["return zlib.crc32(data) & 0xFFFF"]))
        component.decoy(algorithm, "fake-api", "identifier")
    else:
        module.add(function(f"create_{slot}", "kind", ['return {"kind": kind, "ready": True}']))
        module.add(function(f"default_{slot}", "", [f'return create_{slot}("{prose}")']))
        component.decoy(algorithm, "fake-api", "string")


class Repository:
    """One repository of a ladder at one size, first or second twin."""

    def __init__(self, seed, spec, size, twin):
        self.spec, self.size, self.twin = spec, size, twin
        self.edit = spec["twin"] if twin else None
        self.title, self.record = THEMES[spec["theme"]]
        self.app = Component(FIRST_PARTY, FIRST_PARTY)
        self.components = {FIRST_PARTY: self.app}
        self.locked, self.flows = [], False
        self.imports, self.calls, self.globals = ["import app"], [], []
        self.rng = random.Random(f"{ID}/{seed}/{spec['ladder']}/{size}")
        self.needle()
        self.fill()

    # The cryptographic code, the same at every size.

    def dependency(self, name, version, locked=True):
        key = f"{VENDOR}/{name}-{version}"
        component = self.components[key] = Component(key, name)
        if locked:
            self.locked.append(key)
        module = component.module(f"{name}/__init__.py", f"{name}: {self.title.lower()} support code.")
        module.add(f'__version__ = "{version}"')
        return component, module

    def place_operation(self, module, name, variant, mode="body", parameters="data", expression=None):
        imports, lines = body(variant, mode, expression)
        module.imp(*imports)
        module.add(function(name, parameters, lines))

    def needle(self):
        spec, edit = self.spec, self.edit
        depth, route, primary = spec["depth"], spec["route"], spec["primary"]
        chosen = spec["alternative"] if edit == "config" else primary
        app_module = self.app.module("app/__init__.py", f"{self.title} application code.")
        chain = [self.dependency(link["name"], link["version"], locked=False) for link in spec["chain"]]
        leaf, leaf_module = chain[-1] if depth else (self.app, app_module)
        extra = {"name-arg": "scheme", "ref-arg": "digest"}.get(route)
        parameters = "data" + (f", {extra}" if extra else "")
        passed = f"data, {extra}" if extra else "data"
        feature = spec["chain"][-1]["function"] if depth else spec["stage"]
        constant, flag = spec["constant"], spec["flag"]
        running = edit not in ("unreach", "guard")

        # Blocks hold every algorithm either twin can give a component, so no look-alike moves an answer.
        for variant in (primary, spec.get("alternative")):
            if variant:
                leaf.block(variant)
                self.app.block(variant)

        # The call itself, in the last dependency of the chain or in first-party code.
        entry = f'{spec["class"]}("{self.title.split()[0].lower()}").{feature}' if route == "class" else feature
        if route == "class":
            imports, lines = body(primary)
            leaf_module.imp(*imports)
            method = "\n".join("        " + line for line in lines)
            leaf_module.add(
                f"class {spec['class']}:\n    def __init__(self, label):\n        self.label = label\n\n"
                f"    def {feature}(self, data):\n{method}"
            )
        elif route == "import-time":
            self.place_operation(leaf_module, f"_{spec['helper']}", primary)
            leaf_module.add(f'{constant} = _{spec["helper"]}(b"{self.title.split()[0].lower()}")')
            leaf_module.add(function(feature, "data", ["return data[:8]"]))
        elif route == "name-arg":
            self.place_operation(leaf_module, feature, primary, "byname", parameters, "scheme")
        elif route == "name-local":
            leaf_module.add(f'{constant} = "{chosen.name}"')
            self.place_operation(leaf_module, feature, primary, "byname", expression=constant)
            leaf.exact.update(chosen.var)
        elif route == "ref-arg":
            self.place_operation(leaf_module, feature, primary, "ref", parameters, "digest")
        else:
            self.place_operation(leaf_module, feature, primary)

        level = None
        if route in ("name-arg", "ref-arg"):
            level = "flow-cross-component" if depth else "flow-cross-file"
        elif route == "name-local":
            level = "flow"
        self.flows = route in ("name-arg", "name-local")
        if route == "import-time" or running:
            leaf.use(chosen if route != "import-time" else primary, depth, level)
        else:
            leaf.hold(primary, "dead-call")

        # Each dependency of the chain hands the data to the next one.
        for index in range(depth - 1, 0, -1):
            link, target = spec["chain"][index - 1], spec["chain"][index]
            module = chain[index - 1][1]
            called = self.reference(module, target["name"], entry if index == depth - 1 else target["function"], link["style"])
            module.add(function(link["function"], parameters, [f"return {called}({passed})"]))
        # The value that names the algorithm, where first-party code keeps it.
        given = None
        if route == "name-arg":
            given = constant
            holder = f'{constant} = "{chosen.name}"'
            if depth:
                app_module.add(holder)
            else:
                self.globals.append(holder)
            self.app.exact.update(chosen.var)
        elif route == "ref-arg":
            given = chosen.ref_literal[1]
            (app_module if depth else self).imp(*chosen.ref_literal[0])
            if depth:
                self.app.hold(chosen, "unselected")
        if depth:
            first = spec["chain"][0]
            called = self.reference(app_module, first["name"], entry if depth == 1 else first["function"], spec["import"])
            lines = [f"return {called}(data{', ' + given if given else ''})"]
            if "guard" in TWINS[route] and spec["twin"] == "guard":
                app_module.add(f"{flag} = {edit != 'guard'}")
                lines = [f"if {flag}:", "    " + lines[0], "return None"]
            app_module.add(function(spec["stage"], "data", lines))
            argument = "payload"
        else:
            if spec["twin"] == "guard":
                app_module.add(f"{flag} = {edit != 'guard'}")
                app_module.add(function(f"{spec['stage']}_checked", "data", [f"if {flag}:", f"    return {entry}(data)", "return None"]))
                entry = f"{spec['stage']}_checked"
            argument = "payload" + (f", {given}" if given else "")
        stage = entry if not depth else spec["stage"]
        self.calls.append(f"outcome = app.{stage}({argument})" if edit != "unreach" else "outcome = len(payload)")

        # Another release of the last dependency, with another algorithm, that the lock leaves out.
        if spec["release"]:
            release, last = spec["release"], spec["chain"][-1]
            twin_component, twin_module = self.dependency(last["name"], release["version"], locked=False)
            variant = release["alternative"] if edit == "latent" and spec["latent"] == "release" else release["variant"]
            if route == "class":
                imports, lines = body(variant)
                twin_module.imp(*imports)
                method = "\n".join("        " + line for line in lines)
                twin_module.add(
                    f"class {spec['class']}:\n    def __init__(self, label):\n        self.label = label\n\n"
                    f"    def {feature}(self, data):\n{method}"
                )
            elif route == "import-time":
                self.place_operation(twin_module, f"_{spec['helper']}", variant)
                twin_module.add(f'{constant} = _{spec["helper"]}(b"{self.title.split()[0].lower()}")')
                twin_module.add(function(feature, "data", ["return data[:8]"]))
            else:
                self.place_operation(twin_module, feature, variant)
            twin_component.block(variant, release["variant"], release.get("alternative") or variant)
            if edit == "lock":
                # The lock now names the other release. The two swap their answers.
                twin_component.use(variant, depth) if route == "import-time" or running else None
                leaf.uses, leaf.implied_run = {}, set()
                leaf.hold(primary, "unlocked")
                self.locked.append(twin_component.key)
            else:
                twin_component.hold(variant, "unlocked")
                self.locked.append(leaf.key)
        elif depth:
            self.locked.append(leaf.key)
        self.locked += [component.key for component, _ in chain[:-1]]

        if spec["unloaded"]:
            item = spec["unloaded"]
            component, module = self.dependency(item["name"], item["version"])
            variant = item["alternative"] if edit == "latent" and spec["latent"] == "unloaded" else item["variant"]
            self.place_operation(module, item["function"], variant)
            component.hold(variant, "unloaded")
            component.block(variant, item["variant"], item.get("alternative") or variant)
        if spec["side"]:
            item = spec["side"]
            component, module = self.dependency(item["name"], item["version"])
            self.place_operation(module, item["function"], item["variant"])
            component.use(item["variant"], 1)
            component.block(item["variant"])
            called = self.reference(app_module, item["name"], item["function"], item["style"])
            app_module.add(function(item["stage"], "data", [f"return {called}(data)"]))
            self.calls.append(f"extra = app.{item['stage']}(payload)")
        if spec["first"]:
            item = spec["first"]
            self.place_operation(app_module, item["function"], item["variant"])
            self.app.use(item["variant"], 0)
            self.app.block(item["variant"])
            self.calls.append(f"second = app.{item['function']}(payload)")
        if spec["dead"]:
            item = spec["dead"]
            variant = item["alternative"] if edit == "latent" and spec["latent"] == "dead" else item["variant"]
            component, module = {
                "app": (self.app, app_module), "leaf": (leaf, leaf_module),
                "link": chain[0] if depth > 1 else (self.app, app_module),
            }[item["where"]]
            self.place_operation(module, item["function"], variant)
            trait = "unlocked" if component is leaf and edit == "lock" and spec["release"] else "dead-call"
            component.hold(variant, trait)
            component.block(variant, item["variant"], item.get("alternative") or variant)

        for where, kind, number, slot in spec["decoys"]:
            component, module = {
                "app": (self.app, app_module), "leaf": (leaf, leaf_module),
                "link": chain[0] if depth > 1 else (self.app, app_module),
            }[where]
            algorithm = self.absent(component, number)
            if algorithm:
                decoy(component, module, kind, algorithm, slot)
        for (template, salt), (component, module) in zip(spec["helpers"], [(self.app, app_module), *chain]):
            parameters, _, lines = LEAVES[template]
            module.add(function(f"{spec['helper']}_{salt % 97}", ", ".join(name for name, _ in parameters),
                                lines(random.Random(salt))))
        self.needles = set(self.components)

    def imp(self, *lines):
        self.imports += [line for line in lines if line not in self.imports]

    def reference(self, module, package, name, style):
        """Import ``name`` of a dependency into ``module`` and return how to call it."""
        root = name.split("(")[0].split(".")[0]
        if style == 1:
            module.imp(f"from {package} import {root}")
            return name
        if style == 2 and root == name:
            module.imp(f"from {package} import {name} as {name}_impl")
            return f"{name}_impl"
        module.imp(f"import {package}")
        return f"{package}.{name}"

    def absent(self, component, number):
        """An algorithm that no twin of this component holds, uses or leaves unknown."""
        implied = set()
        for variant in VARIANTS:
            if reach(variant) & component.blocked:
                implied |= set(variant.implied)
        choices = [a for a in VOCABULARY if a not in component.blocked | implied | component.exact]
        return choices[number % len(choices)] if choices else None

    # The code that does no cryptography, which grows with the size.

    def fill(self):
        spec, rng, size = self.spec, self.rng, self.size
        fixed = sum(len(component.modules) for component in self.components.values()) + 2  # main.py and the lock
        room = size - fixed
        assert room >= 0, (spec["ladder"], size, fixed)
        count = spec["counts"][size] if size > 10 else (1 if room >= 3 else 0)
        fillers = []
        for entry in spec["fillers"][:count]:
            locked = entry["status"] != "old"
            component, _ = self.dependency(entry["name"], entry["version"], locked=locked)
            fillers.append((component, entry["status"]))
            room -= 1
        # Share the remaining files: first-party code, the dependencies of the ladder, then the rest.
        shares = {}
        if fillers:
            shares[FIRST_PARTY] = int(room * rng.uniform(0.08, 0.14)) if size > 10 else max(0, room - 1)
            scale = {10: 0, 100: 3, 1000: 14, 10000: 60}[size]
            for key in sorted(self.needles - {FIRST_PARTY}):
                shares[key] = rng.randint(scale // 4, scale) if scale else 0
            left = room - sum(shares.values())
            assert left >= len(fillers), (spec["ladder"], size, left)
            weights = [rng.lognormvariate(0, 0.8) for _ in fillers]
            for (component, _), weight in zip(fillers, weights):
                shares[component.key] = 1 + int((left - len(fillers)) * weight / sum(weights))
            shares[fillers[0][0].key] += room - sum(shares.values())
        else:
            shares[FIRST_PARTY] = room
        builder = Filler(self, rng)
        for component, status in fillers:
            builder.grow(component, shares[component.key], status)
        for key in sorted(self.needles - {FIRST_PARTY}):
            builder.grow(self.components[key], shares.get(key, 0), "needle")
        stages = builder.grow(self.app, shares[FIRST_PARTY], "app")
        for dotted, name in stages[: STAGES[size]]:
            self.imp(f"import {dotted}")
            self.calls.append(f"checks.append({dotted}.{name}())")

    def files(self):
        lines = [f"record = {self.record!r}", "payload = json.dumps(record, sort_keys=True).encode()", "checks = []"]
        lines += self.calls
        done = "done" if self.edit == "equivalent" else "ready"
        lines.append(f'print("{self.title.lower()} {done}", len(checks))')
        ordered = sorted(self.imports + ["import json"], key=lambda line: (line.startswith("from"), line))
        text = HEADER + "\n" + "\n".join(ordered) + "\n"
        text += "".join(f"\n{line}\n" for line in self.globals)
        text += "\n\n" + function("main", "", lines) + '\n\n\nif __name__ == "__main__":\n    main()\n'
        rng = random.Random(f"{self.spec['ladder']}/{self.size}/lock")
        locked = sorted(self.locked)
        rng.shuffle(locked)
        lock = "LOCKED = (" + "".join(f'\n    "{key}",' for key in locked) + ("\n" if locked else "") + ")\n"
        files = {"main.py": text, LOCK: lock}
        for component in self.components.values():
            for path, module in component.modules.items():
                files[path] = module.text()
        assert len(files) == self.size, (self.spec["ladder"], self.size, len(files))
        return {path: files[path].encode() for path in sorted(files)}

    def intent(self):
        group = f"{self.size} files"
        return {key: component.intent(group, self.flows) for key, component in sorted(self.components.items())}


class Filler:
    """Modules that do ordinary work with plain values and call one another."""

    def __init__(self, repository, rng):
        self.repository, self.rng = repository, rng
        self.public = []  # modules of live dependencies that any later module may import

    def paths(self, component, count):
        """Exactly ``count`` new files under the component's package, some in subpackages."""
        rng, base = self.rng, component.package
        taken = {path[len(component.root):] for path in component.modules}
        flat = [f"{base}/{name}.py" for name in rng.sample(MODULES, len(MODULES))]
        flat = [path for path in flat if path not in taken]
        quota = min(count, rng.randint(6, 28))
        found, spare = flat[:quota], flat[quota:]
        singles = rng.sample(PACKAGES, len(PACKAGES))
        nested = [f"{outer}/{inner}" for outer in singles for inner in rng.sample(PACKAGES, len(PACKAGES)) if outer != inner]
        for package in singles + nested:
            left = count - len(found)
            if left < 2:
                break
            found.append(f"{base}/{package}/__init__.py")
            found += [f"{base}/{package}/{name}.py" for name in rng.sample(MODULES, min(left - 1, rng.randint(6, 70)))]
        found += spare[: count - len(found)]
        assert len(found) == count, (component.key, count, len(found))
        return found

    def grow(self, component, count, status):
        """Add ``count`` files to a component. Return the entry functions of first-party modules."""
        rng, stages = self.rng, []
        modules = []  # (dotted name, functions) of this component, in the order written
        paths = self.paths(component, count) if count else []
        shown = max(1, len(paths) * 3 // 10)
        for number, inside in enumerate(paths):
            dotted = inside[:-3].replace("/", ".")
            if inside.endswith("/__init__.py"):
                component.module(inside, f"{dotted[:-9]}: internal modules.")
                continue
            module = component.module(inside, f"{dotted}: {rng.choice(PHRASES)}.")
            reachable = list(modules)
            if status not in ("old",):
                reachable += self.public
            if status == "live" and number < shown:
                # A module others may import sees only modules others may import.
                reachable = [entry for entry in reachable if entry[2]]
            functions = self.write(component, module, dotted, reachable, status)
            entry = (dotted, functions, status in ("live", "app") and number < shown)
            modules.append(entry)
            if status == "live" and number < shown:
                self.public.append(entry)
            if status == "app":
                name = f"run_{rng.choice(NOUNS)}"
                lines = self.compose(module, dotted, [], functions, 3, set(function[0] for function in functions) | {name})
                module.add(function(name, "", lines))
                stages.append((dotted, name))
            if rng.random() < 0.07:
                algorithm = self.repository.absent(component, rng.randrange(len(VOCABULARY)))
                if algorithm:
                    decoy(component, module, rng.choice(DECOYS), algorithm, rng.randrange(900))
        return stages

    def write(self, component, module, dotted, reachable, status):
        """Two to five functions. Return ``(name, parameters, returns, level, how to call it)``."""
        rng = self.rng
        seen = rng.sample(reachable, min(len(reachable), rng.randint(0, 3)))
        functions, names = [], set()
        visible = []  # (call expression, parameters, returns, level)
        for other_dotted, other_functions, _ in seen:
            style = rng.randrange(3)
            same = other_dotted.rpartition(".")[0] == dotted.rpartition(".")[0]
            for name, parameters, returns, level in other_functions:
                tail = other_dotted.rpartition(".")[2]
                if style == 1 and same and tail not in names:
                    module.imp(f"from . import {tail}")
                    call = f"{tail}.{name}"
                elif style == 2 and name not in names:
                    module.imp(f"from {other_dotted} import {name}")
                    call = name
                else:
                    module.imp(f"import {other_dotted}")
                    call = f"{other_dotted}.{name}"
                visible.append((call, parameters, returns, level))
            names |= {other_dotted.rpartition(".")[2]} | {name for name, *_ in other_functions}
        if rng.random() < 0.5:
            module.add(f"{rng.choice(('LIMIT', 'WINDOW', 'BATCH', 'RETRIES'))} = {rng.choice((4, 16, 40, 250))}")
        for _ in range(rng.randint(2, 5)):
            name = f"{rng.choice(VERBS)}_{rng.choice(NOUNS)}"
            if name in names:
                continue
            names.add(name)
            level = 0
            callable_ = [entry for entry in visible if entry[3] < 2] + [
                (entry[0], entry[1], entry[2], entry[3]) for entry in functions if entry[3] < 2
            ]
            if callable_ and rng.random() < 0.45:
                parameters, _, _ = LEAVES[rng.randrange(len(LEAVES))]
                parameters = parameters[:1]
                level = 1 + max(entry[3] for entry in callable_)
                level = min(level, 2)
                usable = [entry for entry in callable_ if entry[3] < level]
                lines, returns = self.calls(parameters, usable, 2 if level > 1 else rng.randint(1, 2))
            else:
                parameters, returns, lines = LEAVES[rng.randrange(len(LEAVES))]
                lines = lines(rng)
            doc = rng.choice(PHRASES).capitalize() + "." if rng.random() < 0.2 else None
            text = function(name, ", ".join(p for p, _ in parameters), lines, doc=doc)
            if rng.random() < 0.1:
                text = f"# {rng.choice(PHRASES).capitalize()}.\n" + text
            module.add(text)
            functions.append((name, parameters, returns, level))
        if not functions:
            parameters, returns, lines = LEAVES[0]
            module.add(function("normalise_text", "text", lines(rng)))
            functions.append(("normalise_text", parameters, returns, 0))
        return functions

    def argument(self, kind, parameters):
        for name, held in parameters:
            if held == kind:
                return name
        return self.rng.choice(SAMPLES[kind])

    def calls(self, parameters, usable, count):
        """Statements that call a few earlier functions, and what the result is."""
        rng, lines, results = self.rng, [], []
        for target, (call, wanted, _, _) in zip(("first", "second"), rng.sample(usable, min(count, len(usable)))):
            given = ", ".join(self.argument(kind, parameters) for _, kind in wanted)
            lines.append(f"{target} = {call}({given})")
            results.append(target)
        if rng.random() < 0.5:
            lines.append("return " + " + ".join(f"len(str({name}))" for name in results))
            return lines, "count"
        lines.append("return " + ' + "/" + '.join(f"str({name})" for name in results))
        return lines, "text"

    def compose(self, module, dotted, parameters, functions, level, names):
        usable = [entry for entry in functions if entry[3] < level]
        lines, _ = self.calls(parameters, usable, 2)
        return lines


def render(seed, index):
    size, ladder, twin = place(index)
    repository = Repository(seed, draw(seed, ladder), size, twin)
    intent = {key: {**case, "index": index, "pair": index // 2} for key, case in repository.intent().items()}
    return repository.files(), intent


def build(seed, limit=None):
    """Every repository of the suite, or the first ``limit``, with the intent of each component."""
    return {repository_name(seed, index): render(seed, index) for index in range(limit or REPOSITORIES)}
