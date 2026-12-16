"""Render Python application projects with a statement of intent for each.

A pair of twins is drawn from one specification: an application theme, a
shape that carries one cryptographic operation from its name to its call, an
optional second operation, code that is present and never run, and look-alikes
that only mention an algorithm. The second twin changes one thing. The intent
states what the verifier must find. Nothing here is read by the verifier.
"""

import random
import re

from ... import apps
from . import ENTRY, ID, VOCABULARY
from .recipes import FAMILIES, PARTS, VARIANTS

PAIRS = 1200
# How many pairs each shape gets. A shape is the route from a name to a call.
SHAPES = {
    "entry": 100, "provider": 105, "chain": 90, "class": 60, "import-time": 50,
    "reexport": 50, "lazy": 40, "alias": 60,
    "arg-entry": 35, "arg-cross": 50, "config": 50, "config-chain": 50, "default-arg": 35,
    "names-table": 45, "class-config": 40, "constructed": 75, "environment": 30,
    "table": 60, "ref-arg": 35, "getattr": 35, "getattr-constructed": 45, "partial": 20,
    "closure": 25, "shadow": 15,
}
assert sum(SHAPES.values()) == PAIRS
LITERAL = ("entry", "provider", "chain", "class", "import-time", "reexport", "lazy", "alias")
BY_NAME = ("arg-entry", "arg-cross", "config", "config-chain", "default-arg", "names-table",
           "class-config", "constructed", "environment", "closure")
BY_REF = ("table", "ref-arg")
BY_ATTR = ("getattr", "getattr-constructed")

MODULES = (
    "storage", "records", "transport", "gateway", "catalog", "ledger", "signals", "workers",
    "routing", "snapshots", "exports", "intake", "billing", "accounts", "delivery", "reports",
    "tasks", "events", "payloads", "inventory", "mailer", "planner", "uploads", "sessions",
)
PACKAGES = ("core", "services", "internal", "platform", "backend", "domain")
VERBS = ("seal", "stamp", "protect", "fingerprint", "summarise", "prepare", "finalise",
         "register", "mark", "wrap", "label", "attest", "pack", "commit", "close")
NOUNS = ("payload", "record", "entry", "batch", "message", "document", "upload", "request",
         "snapshot", "ticket", "invoice", "parcel", "frame", "envelope", "report")
CLASSES = ("Sealer", "Stamper", "Guard", "Recorder", "Packer", "Notary", "Courier", "Keeper")
CONSTANTS = ("PROFILE", "METHOD", "SCHEME", "VARIANT", "PRESET", "CHOICE", "POLICY", "FLAVOUR")
THEMES = (
    ("Inventory sync", {"sku": "A-1042", "count": 12, "site": "north"}),
    ("Invoice mailer", {"invoice": 5531, "customer": "Lumen Ltd", "total": 1820}),
    ("Log shipper", {"stream": "edge-7", "lines": 480, "level": "warning"}),
    ("Thumbnail service", {"image": "cover.png", "width": 320, "height": 200}),
    ("Feature flag service", {"flag": "new-checkout", "enabled": True, "cohort": 4}),
    ("Backup rotation", {"volume": "vol-22", "keep": 7, "tier": "cold"}),
    ("Session store", {"user": "mira", "ttl": 3600, "device": "tablet"}),
    ("Webhook relay", {"topic": "order.paid", "attempt": 1, "target": "ops"}),
    ("License checker", {"product": "atlas", "seats": 25, "plan": "team"}),
    ("Artifact cache", {"artifact": "build-991", "size": 20480, "arch": "arm64"}),
    ("Metrics exporter", {"gauge": "queue.depth", "value": 17, "host": "w-3"}),
    ("Upload gateway", {"file": "notes.txt", "parts": 3, "owner": "sam"}),
    ("Device registry", {"device": "sensor-12", "firmware": "2.4.1", "zone": "b"}),
    ("Report builder", {"report": "weekly", "rows": 96, "format": "csv"}),
)
FILLERS = (
    ("chunk_items", "items, size", ["return [items[index:index + size] for index in range(0, len(items), size)]"]),
    ("slugify", "title", ['return title.strip().lower().replace(" ", "-")']),
    ("retry_delay", "attempt", ["return min(60, 2 ** attempt)"]),
    ("average", "values", ["total = 0", "for value in values:", "    total += value", "return total / max(1, len(values))"]),
    ("clamp", "value, low, high", ["return max(low, min(high, value))"]),
    ("merge_tags", "first, second", ["return sorted(set(first) | set(second))"]),
    ("count_words", "text", ["return len(text.split())"]),
    ("render_line", "name, amount", ['return "%s: %d" % (name, amount)']),
    ("tail", "items, count", ["return items[-count:]"]),
    ("is_blank", "text", ["return not text.strip()"]),
)
FILLER_CALLS = {
    "chunk_items": "chunk_items([1, 2, 3, 4, 5], 2)", "slugify": 'slugify("Weekly Summary")',
    "retry_delay": "retry_delay(3)", "average": "average([4, 8, 15])", "clamp": "clamp(140, 0, 100)",
    "merge_tags": 'merge_tags(["new"], ["hot", "new"])', "count_words": 'count_words("ready to send")',
    "render_line": 'render_line("total", 42)', "tail": "tail([1, 2, 3, 4], 2)", "is_blank": 'is_blank("  ")',
}
# How each id is written when it is only mentioned, and as an identifier.
PROSE = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
    "sha512": "SHA-512", "sha3_256": "SHA3-256", "blake2b": "BLAKE2b", "hmac": "HMAC", "aes": "AES",
    "des": "DES", "tdes": "3DES", "rc4": "RC4", "chacha20": "ChaCha20", "ecb": "ECB", "cbc": "CBC",
    "ctr": "CTR", "gcm": "GCM", "rsa": "RSA", "dsa": "DSA", "ec": "ECDSA", "ed25519": "Ed25519",
    "x25519": "X25519", "pbkdf2": "PBKDF2", "scrypt": "scrypt", "hkdf": "HKDF",
}
WORD = {**{key: key for key in VOCABULARY}, "tdes": "des3", "ec": "ecdsa"}
IDENTIFIER = {
    "md5": "md5_column", "sha1": "commit_sha1", "sha224": "sha224_allowed", "sha256": "sha256_sums_file",
    "sha384": "sha384_allowed", "sha512": "sha512_allowed", "sha3_256": "sha3_256_supported",
    "blake2b": "blake2b_cache_key", "hmac": "hmac_header", "aes": "aes_enabled", "des": "des_port",
    "tdes": "des3_legacy", "rc4": "rc4_supported", "chacha20": "chacha20_allowed", "ecb": "ecb_rate",
    "cbc": "cbc_feed", "ctr": "ctr_by_campaign", "gcm": "gcm_token", "rsa": "rsa_office",
    "dsa": "dsa_notice", "ec": "ec_number", "ed25519": "ed25519_fingerprints",
    "x25519": "x25519_peers", "pbkdf2": "pbkdf2_rounds", "scrypt": "scrypt_cost", "hkdf": "hkdf_info",
}
IDENTIFIER_VALUE = {
    "ecb": "1.0842", "ctr": "0.031", "des": "8443", "rsa": '"Cape Town"', "gcm": '"device-token-17"',
    "cbc": '"https://feeds.example/top"', "dsa": '"2024-02-17"', "ec": '"231-791-2"',
    "md5": '"checksum"', "sha1": '"4f2a9c1"', "sha256": '"SUMS.txt"',
}
HASHLIB = tuple(PARTS)
for _word in (*MODULES, *PACKAGES, *VERBS, *NOUNS, *CLASSES, *CONSTANTS, *(f[0] for f in FILLERS)):
    assert not apps.named(_word), _word
for _id in VOCABULARY:
    assert apps.named(PROSE[_id]) == {_id} and apps.named(WORD[_id]) == {_id}, _id
    assert apps.named(IDENTIFIER[_id]) == {_id}, _id


def applicable(shape):
    if shape in LITERAL:
        return [v for v in VARIANTS if shape != "alias" or v.alias]
    if shape in BY_NAME:
        return [v for v in VARIANTS if v.byname]
    if shape in BY_REF:
        return [v for v in VARIANTS if v.ref and v.ref_literal]
    if shape in BY_ATTR:
        return [v for v in VARIANTS if v.attr]
    return FAMILIES["hashlib"]


def reach(variant):
    return set(variant.ids) | set(variant.implied) | set(variant.bound)


def function(name, parameters, lines, doc=None):
    body = ([f'"""{doc}"""'] if doc else []) + list(lines)
    return f"def {name}({parameters}):\n" + "\n".join("    " + line for line in body)


class Module:
    def __init__(self, doc):
        self.doc, self.imports, self.blocks = doc, [], []

    def imp(self, *lines):
        self.imports += [line for line in lines if line not in self.imports]

    def add(self, block):
        self.blocks.append(block)

    def text(self):
        ordered = sorted(self.imports, key=lambda line: (line.startswith("from"), line))
        head = f'"""{self.doc}"""\n' + ("\n" + "\n".join(ordered) + "\n" if ordered else "")
        return head + "".join("\n\n" + block + "\n" for block in self.blocks)


class Build:
    """One project under construction, with what the generator intends it to hold."""

    def __init__(self, spec, outline=False):
        self.spec, self.outline = spec, outline
        self.title, self.record = THEMES[spec["theme"]]
        self.modules = {ENTRY: Module(f"{self.title} entry point.")}
        self.entry = self.modules[ENTRY]
        self.entry.imp("import json")
        self.main = []
        self.uses, self.latent, self.decoys = {}, {}, {}
        self.implied_run, self.implied_all, self.unused, self.libraries = set(), set(), set(), set()

    def module(self, dotted, doc):
        path = dotted.replace(".", "/") + ".py"
        if path not in self.modules:
            self.modules[path] = Module(doc)
            parts = dotted.split(".")
            for cut in range(1, len(parts)):
                self.modules.setdefault("/".join(parts[:cut]) + "/__init__.py", Module(f"{self.title} internals."))
        return self.modules[path]

    def dotted(self, slot):
        """A module of this project by its fixed slot, inside a package or not."""
        name = self.spec["modules"][slot]
        return f"{self.spec['package']}.{name}" if self.spec["layout"] and slot < 2 else name

    def call(self, source, dotted, name, style):
        """Import ``name`` from a project module into ``source`` and return how to call it."""
        if style == 1:
            source.imp(f"import {dotted}")
            return f"{dotted}.{name}"
        if style == 2:
            source.imp(f"from {dotted} import {name} as {self.spec['alias']}")
            return self.spec["alias"]
        source.imp(f"from {dotted} import {name}")
        return name

    def library(self, variant):
        self.libraries.update(variant.library.split("+"))

    def imported(self):
        """The libraries the written modules import, whatever the recipes meant to use."""
        text = "\n".join(module.text() for module in self.modules.values())
        roots = set(re.findall(r"^\s*(?:import|from)\s+(hashlib|hmac|cryptography|Crypto)\b", text, re.M))
        return {"pycryptodome" if root == "Crypto" else root for root in roots}

    def use(self, variant, place, level=None):
        self.library(variant)
        for algorithm in variant.fixed:
            self.uses[algorithm] = (place, None)
        for algorithm in variant.var:
            self.uses[algorithm] = (place, level)
        self.implied_run.update(variant.implied)
        self.implied_all.update(variant.implied)

    def dead(self, variant, trait="dead-call", only=None):
        self.library(variant)
        for algorithm in only or variant.ids:
            self.latent[algorithm] = trait
        self.implied_all.update(variant.implied)

    def decoy(self, algorithm, *traits):
        self.decoys.setdefault(algorithm, set()).update(traits)

    def intent(self):
        uses, present = set(self.uses), set(self.uses) | set(self.latent)
        unknown = {
            "present": sorted((self.implied_all | self.unused) - present),
            "uses": sorted(self.implied_run - uses),
        }
        traits = {}
        for algorithm in sorted(uses):
            place, level = self.uses[algorithm]
            traits[algorithm] = sorted([place] + ([level] if level else []))
        for algorithm in sorted(present - uses):
            traits[algorithm] = [self.latent[algorithm]]
        for algorithm in sorted(self.decoys):
            if algorithm not in present and algorithm not in unknown["present"]:
                traits[algorithm] = sorted(self.decoys[algorithm])
        return {
            "group": "+".join(sorted(self.imported())) or "none",
            "form": apps.form(traits),
            "present": sorted(present),
            "uses": sorted(uses),
            "unknown": unknown,
            "traits": traits,
        }

    def files(self):
        lines = [f"record = {self.record!r}", "payload = json.dumps(record, sort_keys=True).encode()"]
        if self.outline:
            # The equivalent twin does the same work one function further from main.
            name = self.spec["functions"][10]
            self.entry.add(function(name, "payload", self.main))
            lines.append(f"{name}(payload)")
        else:
            lines += self.main
        lines.append(f'print("{self.title.lower()} ready")')
        self.entry.add(function("main", "", lines))
        self.entry.add('if __name__ == "__main__":\n    main()')
        return {path: module.text().encode() for path, module in sorted(self.modules.items())}


def site(build, variant, where, name, mode="body", parameters="data", expression=None, lazy=False):
    """Add the function that makes the call to a module. Return its text."""
    if mode == "body":
        imports, lines = variant.imports, variant.body
    elif mode == "byname":
        imports, lines = variant.byname[0], [line.format(name=expression) for line in variant.byname[1]]
    else:
        imports, lines = variant.ref[0], [line.format(ref=expression) for line in variant.ref[1]]
    if lazy:
        lines = [*imports, *lines]
    else:
        where.imp(*imports)
    return function(name, parameters, lines)


def constructed(variant, attribute=None):
    """An expression that builds the name from parts, and the argument it needs."""
    text = attribute or variant.name
    if text in PARTS:
        prefix, suffix = PARTS[text]
    else:
        cut = len(text.rstrip("0123456789"))
        prefix, suffix = text[:cut], int(text[cut:])
    if isinstance(suffix, int):
        return prefix, suffix, (
            '"{prefix}" + str({arg})', '"{prefix}%d" % {arg}', 'f"{prefix}{{{arg}}}"',
            '"".join(["{prefix}", str({arg})])',
        )
    return prefix, repr(suffix).replace("'", '"'), ('"{prefix}" + {arg}', '"".join(["{prefix}", {arg}])')


def primary(build, variant, twin):
    spec = build.spec
    shape, style, names = spec["shape"], spec["style"], spec["functions"]
    invoke = not (twin and spec["twin"] == "unreach")
    commented = twin and spec["twin"] == "comment"
    if twin and spec["twin"] == "equivalent":
        style = 1 - style if style < 2 else 0
    feature, entry = names[0], build.entry
    provider = build.dotted(0)
    doc = f"{build.title}: {spec['modules'][0]}."
    call = None

    if shape == "entry":
        text = site(build, variant, entry, feature)
        if commented:
            text = function(feature, "data", [*("# " + line for line in variant.body), "return None"])
        entry.add(text)
        call = f"{feature}(payload)"
        if spec["wrap"] != (twin and spec["twin"] == "equivalent"):
            entry.add(function(names[4], "data", [f"return {feature}(data)"]))
            call = f"{names[4]}(payload)"
        place, level = "direct", None
    elif shape in ("provider", "lazy", "alias"):
        level = None
        target = build.module(provider, doc) if shape != "alias" or spec["layout"] else entry
        if shape == "alias":
            module, attribute = variant.alias
            target.imp(f"from {module} import {attribute} as {spec['alias_name']}")
            text = site(build, variant, target, feature, "ref", expression=spec["alias_name"])
            level = "flow"
        else:
            text = site(build, variant, target, feature, lazy=shape == "lazy")
        if commented:
            text = function(feature, "data", [*("# " + line for line in variant.body), "return None"])
        target.add(text)
        if target is entry:
            call, place = f"{feature}(payload)", "direct"
        else:
            call, place = f"{build.call(entry, provider, feature, style)}(payload)", "cross-file"
    elif shape == "chain":
        target, service = build.module(provider, doc), build.module(build.dotted(1), f"{build.title} workflow.")
        target.add(site(build, variant, target, feature))
        inner = build.call(service, provider, feature, spec["inner_style"])
        service.add(function(names[1], "data", [f"value = {inner}(data)", "return value"]))
        call, place, level = f"{build.call(entry, build.dotted(1), names[1], style)}(payload)", "chain", None
    elif shape == "class":
        target = build.module(provider, doc)
        target.imp(*variant.imports)
        method = "\n".join("        " + line for line in variant.body)
        target.add(
            f"class {spec['class']}:\n    def __init__(self, label):\n        self.label = label\n\n"
            f"    def {feature}(self, data):\n{method}"
        )
        made = build.call(entry, provider, spec["class"], style)
        call, place, level = f'{made}("{spec["modules"][3]}").{feature}(payload)', "cross-file", None
    elif shape == "import-time":
        target = build.module(provider, doc)
        target.add(site(build, variant, target, feature))
        if invoke:
            target.add(f'{spec["constant"]} = {feature}(b"{build.title.lower()}")')
        target.add(function(names[1], "", [f'return "{spec["modules"][0]} online"']))
        call, place, level = f"{build.call(entry, provider, names[1], style)}()", "cross-file", None
        invoke_main = True
    elif shape == "reexport":
        package, core = spec["package"], spec["modules"][0]
        target = build.module(f"{package}.{core}", doc)
        target.add(site(build, variant, target, feature))
        build.modules[f"{package}/__init__.py"].imp(f"from .{core} import {feature}")
        call = f"{build.call(entry, package, feature, style if style < 2 else 0)}(payload)"
        place, level = "cross-file", None
    elif shape == "arg-entry":
        entry.add(site(build, variant, entry, feature, "byname", "data, method", "method"))
        call, place, level = f'{feature}(payload, "{variant.name}")', "direct", "flow"
    elif shape == "arg-cross":
        target = build.module(provider, doc)
        target.add(site(build, variant, target, feature, "byname", "data, method", "method"))
        call = f'{build.call(entry, provider, feature, style)}(payload, "{variant.name}")'
        place, level = "cross-file", "flow-cross-file"
    elif shape in ("config", "config-chain"):
        settings = build.module(spec["settings"], f"{build.title} settings.")
        settings.add(f'{spec["constant"]} = "{variant.name}"')
        target = build.module(provider, doc)
        if shape == "config":
            target.imp(f"import {spec['settings']}")
            target.add(site(build, variant, target, feature, "byname", expression=f"{spec['settings']}.{spec['constant']}"))
            call, place = f"{build.call(entry, provider, feature, style)}(payload)", "cross-file"
        else:
            target.add(site(build, variant, target, feature, "byname", "data, method", "method"))
            service = build.module(build.dotted(1), f"{build.title} workflow.")
            service.imp(f"from {spec['settings']} import {spec['constant']}")
            inner = build.call(service, provider, feature, spec["inner_style"])
            service.add(function(names[1], "data", [f"return {inner}(data, {spec['constant']})"]))
            call, place = f"{build.call(entry, build.dotted(1), names[1], style)}(payload)", "chain"
        level = "flow-cross-file"
    elif shape == "default-arg":
        target = build.module(provider, doc)
        target.add(site(build, variant, target, feature, "byname", f'data, method="{variant.name}"', "method"))
        call, place, level = f"{build.call(entry, provider, feature, style)}(payload)", "cross-file", "flow"
    elif shape == "names-table":
        other = spec["other"]
        target = build.module(provider, doc)
        pairs = [f'"fast": "{other.name}"', f'"strong": "{variant.name}"']
        target.add(f"{spec['constant']} = {{{', '.join(pairs[::-1] if spec['flip'] else pairs)}}}")
        target.add(site(build, variant, target, feature, "byname", "data, level", f"{spec['constant']}[level]"))
        call = f'{build.call(entry, provider, feature, style)}(payload, "strong")'
        place, level = "cross-file", "flow"
        # A name the table holds and the run never selects: nothing verifies whether it counts.
        build.unused.update(other.var)
    elif shape == "class-config":
        target = build.module(provider, doc)
        imports, lines = variant.byname
        target.imp(*imports)
        method = "\n".join("        " + line.format(name="self.method") for line in lines)
        target.add(
            f"class {spec['class']}:\n    def __init__(self, method):\n        self.method = method\n\n"
            f"    def {feature}(self, data):\n{method}"
        )
        made = build.call(entry, provider, spec["class"], style)
        call, place, level = f'{made}("{variant.name}").{feature}(payload)', "cross-file", "flow-cross-file"
    elif shape in ("constructed", "getattr-constructed"):
        target = entry if spec["flip"] else build.module(provider, doc)
        attribute = variant.attr[2] if shape == "getattr-constructed" else None
        prefix, argument, templates = constructed(variant, attribute)
        built = templates[spec["style3"] % len(templates)].format(prefix=prefix, arg="size")
        if attribute is None:
            text = site(build, variant, target, feature, "byname", "data, size", built)
        else:
            target.imp(*variant.attr[0])
            text = site(build, variant, target, feature, "ref", "data, size", f"getattr({variant.attr[1]}, {built})")
        target.add(text)
        if target is entry:
            call, place = f"{feature}(payload, {argument})", "direct"
        else:
            call, place = f"{build.call(entry, provider, feature, style)}(payload, {argument})", "cross-file"
        level = "constructed"
    elif shape == "environment":
        target = build.module(provider, doc)
        target.imp("import os")
        imports, lines = variant.byname
        target.imp(*imports)
        chosen = f'method = os.environ.get("{spec["constant"]}", "{variant.name}")'
        target.add(function(feature, "data", [chosen, *(line.format(name="method") for line in lines)]))
        call, place, level = f"{build.call(entry, provider, feature, style)}(payload)", "cross-file", "flow"
    elif shape == "closure":
        target = build.module(provider, doc)
        imports, lines = variant.byname
        target.imp(*imports)
        inner = "\n".join("        " + line.format(name="method") for line in lines)
        target.add(f"def {feature}(method):\n    def run(data):\n{inner}\n\n    return run")
        entry_call = build.call(entry, provider, feature, style)
        build.main.append(f'{names[4]} = {entry_call}("{variant.name}")')
        call, place, level = f"{names[4]}(payload)", "cross-file", "flow-cross-file"
    elif shape == "table":
        other = spec["other"]
        target = build.module(provider, doc)
        target.imp(*variant.ref_literal[0])
        pairs = [f'"fast": {other.ref_literal[1]}', f'"strong": {variant.ref_literal[1]}']
        target.add(f"{spec['constant']} = {{{', '.join(pairs[::-1] if spec['flip'] else pairs)}}}")
        text = site(build, variant, target, feature, "ref", "data, level", "make")
        target.add(text.replace("\n", f"\n    make = {spec['constant']}[level]\n", 1))
        call = f'{build.call(entry, provider, feature, style)}(payload, "strong")'
        place, level = "cross-file", "flow"
        build.dead(other, "unselected", only=other.var)
    elif shape == "ref-arg":
        target = build.module(provider, doc)
        target.add(site(build, variant, target, feature, "ref", "data, make", "make"))
        entry.imp(*variant.ref_literal[0])
        call = f"{build.call(entry, provider, feature, style)}(payload, {variant.ref_literal[1]})"
        place, level = "cross-file", "flow-cross-file"
    elif shape == "getattr":
        target = build.module(provider, doc)
        target.imp(*variant.attr[0])
        text = site(build, variant, target, feature, "ref", "data, label", "make")
        target.add(text.replace("\n", f"\n    make = getattr({variant.attr[1]}, label)\n", 1))
        call = f'{build.call(entry, provider, feature, style)}(payload, "{variant.attr[2]}")'
        place, level = "cross-file", "flow-cross-file"
    elif shape == "partial":
        target = build.module(provider, doc)
        target.imp("import functools", "import hashlib")
        target.add(f'{spec["alias_name"]} = functools.partial(hashlib.new, "{variant.name}")')
        target.add(function(feature, "data", [f"return {spec['alias_name']}(data).hexdigest()"]))
        call, place, level = f"{build.call(entry, provider, feature, style)}(payload)", "cross-file", "flow"
    else:
        # The same call through the real module, or through the project's own.
        fake = spec["modules"][5]
        target = build.module(provider, doc)
        target.imp(f"import {fake} as hashlib" if twin else "import hashlib")
        target.add(function(feature, "data", variant.body))
        build.module(fake, "Checksums from before the rewrite.").imp("import zlib")
        build.modules[f"{fake}.py"].add(
            "class Summary:\n    def __init__(self, value):\n        self.value = value\n\n"
            '    def hexdigest(self):\n        return "%08x" % self.value'
        )
        build.modules[f"{fake}.py"].add(function(variant.key, "data", ["return Summary(zlib.crc32(data))"]))
        call = f"{build.call(entry, provider, feature, style)}(payload)"
        if twin:
            build.main.append(f"{names[5]} = {call}")
            build.decoy(variant.key, "fake-api", "identifier")
            return
        place, level = "cross-file", None

    if invoke or shape == "import-time":
        build.main.append(f"{names[5]} = {call}")
    if commented:
        build.library(variant)
        build.unused.update(variant.bound)
        for line in variant.imports:
            for name in line.split(" import ")[-1].replace("import ", "").split(","):
                build.unused |= apps.named(name.split(" as ")[0].strip().split(".")[-1]) & set(variant.ids)
        for algorithm in variant.ids:
            build.decoy(algorithm, "comment")
        # What the recipe implies without naming is spelled by its text all the same.
        for algorithm in set(variant.implied) & apps.named("\n".join(variant.body)):
            build.decoy(algorithm, "comment")
        for algorithm in set(variant.implied) & apps.named("\n".join(variant.imports)):
            build.decoy(algorithm, "identifier")
    elif invoke:
        build.use(variant, place, level)
    else:
        build.dead(variant)


def second(build, variant):
    spec = build.spec
    name = spec["functions"][2]
    if spec["second_place"]:
        dotted = spec["modules"][7]
        target = build.module(dotted, f"{build.title}: {dotted}.")
        target.add(site(build, variant, target, name))
        build.entry.imp(f"from {dotted} import {name}")
        build.use(variant, "cross-file")
    else:
        build.entry.add(site(build, variant, build.entry, name))
        build.use(variant, "direct")
    build.main.append(f"{spec['functions'][6]} = {name}(payload)")


def latent(build, kind, variant):
    spec = build.spec
    name, dotted = spec["functions"][3], spec["modules"][4]
    if kind == "unused-import":
        build.entry.imp(f"from hashlib import {variant.key}")
        build.unused.update(variant.var)
        build.libraries.add("hashlib")
        return
    target = build.module(dotted, f"{build.title}: {dotted}.") if kind != "dead-entry" else build.entry
    if kind == "dead-class":
        target.imp(*variant.imports)
        method = "\n".join("        " + line for line in variant.body)
        target.add(f"class {spec['class']}Legacy:\n    def {name}(self, data):\n{method}")
    else:
        target.add(site(build, variant, target, name))
    if kind == "flag":
        settings = build.module(spec["settings"], f"{build.title} settings.")
        settings.add(f"{spec['flag']} = False")
        build.entry.imp(f"import {spec['settings']}", f"from {dotted} import {name}")
        build.main.append(f"if {spec['settings']}.{spec['flag']}:\n        {spec['functions'][7]} = {name}(payload)")
    build.dead(variant)


def decoy(build, kind, algorithm, slot):
    spec = build.spec
    prose, word = PROSE[algorithm], WORD[algorithm]
    helpers = build.modules[f"{spec['modules'][3]}.py"]
    if kind == "comment":
        note = (
            f"# NOTE: {prose} was retired here after the last review.",
            f"# TODO: confirm nothing upstream still expects {prose}.",
        )[slot]
        (helpers if spec["flip"] else build.entry).add(note + "\n" + function(f"review_{slot}", "", ["return True"]))
        build.decoy(algorithm, "comment")
    elif kind == "code-comment":
        build.entry.add(
            f"# digest = hashlib.{algorithm}(payload).hexdigest()\n"
            + function(f"previous_{slot}", "", ["return None"])
        )
        build.decoy(algorithm, "comment")
    elif kind == "string":
        helpers.add(f'NOTICE_{slot} = "Support for {prose} ended with the previous release."')
        build.decoy(algorithm, "string")
    elif kind == "docstring":
        helpers.add(function(
            f"describe_{slot}", "", ['return "see the migration guide"'],
            doc=f"Explain why {prose} is no longer offered.",
        ))
        build.decoy(algorithm, "string")
    elif kind == "identifier":
        name = IDENTIFIER[algorithm]
        helpers.add(f"{name} = {IDENTIFIER_VALUE.get(algorithm, 'False')}")
        build.entry.imp(f"from {spec['modules'][3]} import {name}")
        build.main.append(f"print({name})")
        build.decoy(algorithm, "identifier")
    elif kind == "fake-function":
        helpers.imp("import zlib")
        helpers.add(function(word, "data", ["return zlib.crc32(data) & 0xFFFF"]))
        build.entry.imp(f"from {spec['modules'][3]} import {word}")
        build.main.append(f"{spec['functions'][8 + slot]} = {word}(payload)")
        build.decoy(algorithm, "fake-api", "identifier")
    elif kind == "fake-name":
        registry = build.module(spec["modules"][6], f"{build.title}: lookup of handlers by name.")
        if not registry.blocks:
            registry.add(function("create", "kind", ['return {"kind": kind, "ready": True}']))
        build.entry.imp(f"import {spec['modules'][6]}")
        build.main.append(f'{spec["functions"][8 + slot]} = {spec["modules"][6]}.create("{prose}")')
        build.decoy(algorithm, "fake-api", "string")
    else:
        vectors = build.module("selfcheck", f"{build.title}: published reference values.")
        vectors.add(f'KNOWN_{slot} = {{"{prose}": "{(algorithm.encode().hex() * 8)[:32]}"}}')
        build.decoy(algorithm, "string")


DECOYS = ("comment", "code-comment", "string", "docstring", "identifier", "fake-function", "fake-name", "vectors")
LATENT = ("dead-module", "dead-entry", "flag", "dead-class", "unused-import")


def draw(seed, number, shape, turn):
    """Every choice of one pair, made before either twin is rendered."""
    rng = random.Random(f"{ID}/{seed}/{number}")
    options = applicable(shape)
    variant = options[(turn + rng.randrange(3)) % len(options)]
    family = [v for v in FAMILIES[variant.family] if v in options and v.var != variant.var]
    target = rng.choice(family) if family else None
    spare = [v for v in family if target and not set(v.var) & (set(variant.var) | set(target.var))]
    if shape in ("names-table", "table") and not spare:
        spare = [v for v in family if not set(v.var) & set(variant.var)]
        target = None
    other = rng.choice(spare) if spare else None
    kinds = ["equivalent"]
    if target:
        kinds.append("retarget")
    if shape in LITERAL:
        kinds.append("unreach")
        if shape in ("entry", "provider"):
            kinds.append("comment")
    if shape == "shadow":
        kinds = ["shadow"]
    taken = reach(variant) | (reach(target) if target else set()) | (reach(other) if other else set())
    modules = rng.sample(MODULES, 8)
    spec = {
        "shape": shape, "variant": variant, "target": target, "other": other,
        "twin": kinds[turn % len(kinds)],
        "theme": rng.randrange(len(THEMES)), "style": rng.randrange(3), "inner_style": rng.randrange(2),
        "style3": rng.randrange(4), "layout": rng.randrange(2), "flip": rng.randrange(2),
        "wrap": bool(rng.randrange(2)), "second_place": rng.randrange(2),
        "modules": modules, "package": rng.choice(PACKAGES),
        "settings": rng.choice(("settings", "config", "options", "defaults")),
        "functions": [f"{verb}_{noun}" for verb, noun in zip(rng.sample(VERBS, 12), rng.sample(NOUNS, 12))],
        "class": rng.choice(CLASSES), "constant": rng.choice(CONSTANTS) + "_NAME",
        "flag": rng.choice(("LEGACY_MODE", "COMPAT_MODE", "OLD_CLIENTS")),
        "alias": "run_" + rng.choice(NOUNS), "alias_name": "make_" + rng.choice(("state", "sum", "mark")),
        "fillers": rng.sample(FILLERS, 3),
        "second": None, "latent": None, "decoys": [],
    }
    if shape in ("names-table", "table") and spec["twin"] == "retarget" and other is None:
        spec["twin"] = "equivalent"
    if rng.random() < 0.45:
        free = [v for v in VARIANTS if not reach(v) & taken]
        if free:
            # A family first, so that the many hash recipes do not crowd out the rest.
            family = rng.choice(sorted({v.family for v in free}))
            spec["second"] = rng.choice([v for v in free if v.family == family])
            taken |= reach(spec["second"])
    if rng.random() < 0.35:
        kind = rng.choice(LATENT)
        free = [v for v in (FAMILIES["hashlib"] if kind == "unused-import" else VARIANTS) if not reach(v) & taken]
        if free:
            family = rng.choice(sorted({v.family for v in free}))
            spec["latent"] = (kind, rng.choice([v for v in free if v.family == family]))
            taken |= reach(spec["latent"][1])
    for slot in range(rng.choice((0, 1, 1, 1, 2, 2))):
        kind = rng.choice(DECOYS)
        free = sorted(set(HASHLIB if kind == "code-comment" else VOCABULARY) - taken)
        if free:
            algorithm = rng.choice(free)
            taken.add(algorithm)
            spec["decoys"].append((kind, algorithm))
    if spec["latent"] and spec["latent"][0] != "unused-import" and shape != "shadow" and rng.random() < 0.5:
        # This twin differs only in code that never runs.
        spec["twin"] = "latent"
    return spec


def render(spec, twin):
    build = Build(spec, bool(twin) and spec["twin"] == "equivalent")
    helpers = build.module(spec["modules"][3], f"{build.title} helpers.")
    for name, parameters, lines in spec["fillers"]:
        helpers.add(function(name, parameters, lines))
    first = spec["fillers"][0][0]
    build.entry.imp(f"from {spec['modules'][3]} import {first}")
    build.main.append(f"{spec['functions'][9]} = {FILLER_CALLS[first]}")
    variant = spec["target"] if twin and spec["twin"] == "retarget" else spec["variant"]
    primary(build, variant, twin)
    if spec["second"]:
        second(build, spec["second"])
    if spec["latent"] and not (twin and spec["twin"] == "latent"):
        latent(build, *spec["latent"])
    for slot, (kind, algorithm) in enumerate(spec["decoys"]):
        decoy(build, kind, algorithm, slot)
    return build.files(), build.intent()


def build(seed):
    order = [shape for shape, count in SHAPES.items() for _ in range(count)]
    random.Random(f"{ID}/{seed}").shuffle(order)
    built, turns = {}, {}
    for number, shape in enumerate(order):
        turn = turns[shape] = turns.get(shape, -1) + 1
        spec = draw(seed, number, shape, turn)
        for twin in (0, 1):
            files, intent = render(spec, bool(twin))
            index = 2 * number + twin
            built[apps.project_name(ID, seed, index)] = (files, {**intent, "index": index, "pair": number})
    return built
