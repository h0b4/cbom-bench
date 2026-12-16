"""Render pairs of small CommonJS applications and predict their answers."""

import random
from collections import defaultdict
from textwrap import indent

from ... import apps
from . import ID, VOCABULARY

# Input module, subject, operation, key, amount, units.
THEMES = (
    ("sessions", "session", "renew", "guest", 30, "minutes"),
    ("archive", "backup", "store", "photos", 128, "blocks"),
    ("hooks", "webhook", "deliver", "orders", 3, "retries"),
    ("inventory", "artifact", "publish", "client", 12, "builds"),
    ("billing", "license", "extend", "studio", 8, "seats"),
    ("inbox", "message", "enqueue", "alerts", 4, "copies"),
    ("sync", "folder", "upload", "team", 32, "files"),
    ("gateway", "request", "forward", "search", 15, "seconds"),
    ("accounts", "account", "unlock", "operator", 5, "attempts"),
    ("ledger", "payment", "capture", "merch", 75, "credits"),
)
HASHES = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "blake2b512")
# Key and IV lengths in bytes.
CIPHERS = {
    "aes-128-ecb": (16, 0), "aes-256-gcm": (32, 12), "aes-192-cbc": (24, 16),
    "aes-256-ctr": (32, 16), "des-ede3-cbc": (24, 8), "des-ecb": (8, 0),
    "des-cbc": (8, 8), "rc4": (16, 0), "chacha20-poly1305": (32, 12),
}
# Ids that are, spelled as the id, a whole name some by-name call accepts.
ACCEPTED = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "rc4", "rsa", "dsa", "ec",
            "ed25519", "x25519", "aes", "hmac")
KEYS = (
    ("generateKeyPairSync", "rsa"), ("generateKeyPairSync", "dsa"),
    ("generateKeyPairSync", "ec"), ("generateKeyPairSync", "ed25519"),
    ("generateKeyPairSync", "x25519"), ("generateKeySync", "aes"),
    ("generateKeySync", "hmac"), ("createECDH", "prime256v1"),
    ("createSign", "RSA-SHA256"),
    ("scryptSync", None),
)
SHAPES = (
    "literal", "alias", "destructure", "option", "config", "argument", "map",
    "switch", "class", "parts", "template", "default", "closure", "bind", "list",
)
DECOYS = (
    "comment", "docs", "log", "error", "constant", "vectors", "name",
    "local", "standby", "table", "import", None,
)


def module(body):
    return ("'use strict';\n\n" + body + "\n").encode()


def records(theme):
    _, subject, action, key, amount, units = theme
    return module(f"""const {subject} = {{
  action: '{action}',
  key: '{key}',
  {units}: {amount}
}};

function encode(item) {{
  const key = item.key.trim().toLowerCase();
  if (!key) throw new Error('Missing {subject} key');
  return [item.action, key, item.{units}].join(':');
}}

module.exports = encode({subject});""")


def settings(algorithm):
    return module(f"""const defaults = {{
  algorithm: '{algorithm}',
  prefix: 'v2',
  limit: 256
}};

function current() {{
  if (!defaults.limit) throw new Error('No quota');
  return defaults;
}}

module.exports = current();""")


def relay(worker, function):
    return module(f"""const submit = require('./{worker}');
const limit = 256;

function {function}(data) {{
  const size = data.length;
  if (size > limit) throw new Error('Record too large');
  const framed = Buffer.concat([Buffer.from('v2:'), data]);
  return submit(framed);
}}

module.exports = {function};""")


CHECKSUMS = module("""function createHash(label) {
  let sum = label.length;
  return {
    update(data) {
      for (const byte of data) sum = (sum + byte) % 65536;
      return this;
    },
    digest() {
      return sum.toString(16);
    }
  };
}

module.exports = { createHash };""")


class Intent:
    def __init__(self, index):
        self.index = index
        self.events = defaultdict(list)
        self.traits = defaultdict(set)
        self.hidden = set()
        self.static_unknown = set()
        # Ids of whole algorithm names held in strings, and whether a call takes its name from elsewhere.
        self.possible, self.flows = set(), False

    def used(self, ids, place, level=None):
        for name in ids:
            self.events[name].append((place, level))

    def case(self, library):
        traits = {key: sorted(value) for key, value in self.traits.items()}
        traits.update({key: apps.easiest(events) for key, events in self.events.items()})
        present = set(self.events) | {
            key for key, names in self.traits.items() if names.intersection(apps.LATENT_TRAITS)
        }
        unknown = (self.hidden | self.static_unknown | (self.possible if self.flows else set())) - present
        for key in unknown:
            traits.pop(key, None)
        return apps.check_case({
            "index": self.index, "pair": self.index // 2,
            "group": "node:crypto" if library else "none", "form": apps.form(traits),
            "present": sorted(present), "uses": sorted(self.events), "traits": traits,
            "unknown": {"present": sorted(unknown), "uses": sorted(self.hidden - self.events.keys())},
        }, VOCABULARY)


def decoy(kind, name, intent):
    if not kind:
        return []
    if kind == "import":
        intent.static_unknown.add("scrypt")
        return ["const { scryptSync: fallback } = require('crypto');"]
    traits = intent.traits["scrypt" if kind == "table" else name]
    if kind == "table":
        traits.add("unselected")
        intent.static_unknown.update(("pbkdf2", "hmac", "sha256"))
        return ["const alternatives = { slow: crypto.scryptSync };"]
    if kind == "standby":
        traits.add("dead-call")
        return ["if (false) {", f"  crypto.createHash('{name}');", "}"]
    if kind in ("comment", "docs"):
        traits.add("comment")
        return [f"// Retired {name} in version 2." if kind == "comment" else
                f"/** Migration from {name} is complete. */"]
    if kind == "name":
        traits.add("identifier")
        symbol = dict(ecb="ecbRate", ctr="ctr", des="desLabel", rsa="rsaRegion",
                      md5="md5Column", gcm="gcmToken")[name]
        return [f"const {symbol} = 7;"]
    if kind == "local":
        traits.update(("identifier", "fake-api"))
        return [f"function {name}(value) {{", "  return value.length % 31;", "}",
                f"const shard = {name}(data);"]
    traits.add("string")
    if kind in ("constant", "vectors") and name in ACCEPTED:
        intent.possible.add(name)
    return [{
        "log": f'console.log("No longer accepting {name}");',
        "error": f"if (!data.length) throw new Error('Expected {name} header');",
        "constant": f"const previous = '{name}';",
        "vectors": f"const vectors = [{{ name: '{name}', value: 'abcd' }}];",
    }[kind]]


def operation(api, algorithm, argument, callee):
    """Statements producing the record token or checking a round trip."""
    if api == "createHash":
        expression = f"{callee}({argument}).update(data).digest('hex')"
    elif api == "createHmac":
        expression = f"{callee}({argument}, 'sample-key').update(data).digest('hex')"
    elif api == "pbkdf2Sync":
        expression = f"{callee}(data, 'account', 100, 32, {argument}).toString('hex')"
    elif api == "hkdfSync":
        expression = f"Buffer.from({callee}({argument}, data, 'salt', 'record', 32)).toString('hex')"
    elif api == "scryptSync":
        expression = f"{callee}(data, 'account', 32, {{ N: 1024 }}).toString('hex')"
    elif api == "createCipheriv":
        size, length = CIPHERS[algorithm]
        iv = f"Buffer.alloc({length}, 1)" if length else "null"
        return [f"const key = Buffer.alloc({size}, 2);", f"const iv = {iv};",
                f"const writer = {callee}({argument}, key, iv);",
                "const body = Buffer.concat([writer.update(data), writer.final()]);",
                f"const reader = crypto.createDecipheriv({argument}, key, iv);",
                *(["reader.setAuthTag(writer.getAuthTag());"]
                  if algorithm in ("aes-256-gcm", "chacha20-poly1305") else []),
                "const output = Buffer.concat([reader.update(body), reader.final()]).equals(data);"]
    elif api == "generateKeyPairSync":
        options = {"rsa": ", { modulusLength: 1024 }",
                   "dsa": ", { modulusLength: 1024, divisorLength: 160 }",
                   "ec": ", { namedCurve: 'prime256v1' }"}.get(algorithm, "")
        lines = [f"const keys = {callee}({argument}{options});"]
        if algorithm == "ed25519":
            return lines + ["const proof = crypto.sign(null, data, keys.privateKey);",
                            "const output = crypto.verify(null, data, keys.publicKey, proof);"]
        if algorithm == "x25519":
            return lines + ["const peer = crypto.generateKeyPairSync('x25519');",
                            "const secret = crypto.diffieHellman({ privateKey: keys.privateKey, publicKey: peer.publicKey });",
                            "const output = secret.length;"]
        return lines + ["const output = keys.publicKey.asymmetricKeyType;"]
    elif api == "generateKeySync":
        expression = f"{callee}({argument}, {{ length: 256 }}).symmetricKeySize"
    elif api == "createECDH":
        expression = f"{callee}({argument}).generateKeys().length"
    else:
        return ["const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
                f"const proof = {callee}({argument}).update(data).sign(keys.privateKey);",
                f"const output = crypto.createVerify({argument}).update(data).verify(keys.publicKey, proof);"]
    return [f"const output = {expression};"]


def selection(shape, name, spare):
    if shape == "option":
        return [f"const algorithm = '{name}';"]
    if shape == "config":
        return ["const algorithm = settings.algorithm;"]
    if shape == "map":
        return [f"const profiles = {{ current: '{name}', archive: '{spare}' }};",
                "const algorithm = profiles.current;"]
    if shape == "list":
        return [f"const supported = ['{name}', '{spare}'];", "const algorithm = supported[0];"]
    if shape == "switch":
        return ["let algorithm;", "switch (data.length > 0) {",
                f"  case true: algorithm = '{name}'; break;",
                f"  default: algorithm = '{spare}';", "}"]
    if shape in ("parts", "template"):
        if name.startswith("aes-"):
            _, size, mode = name.split("-")
            return [f"const algorithm = ['aes', {size}, '{mode}'].join('-');"]
        cut = {"blake2b512": 6, "sha3-256": 4, "md5": 2}.get(name, 3)
        head, tail = name[:cut], name[cut:]
        join = f"'{head}' + bits" if shape == "parts" else f"`{head}${{bits}}`"
        return [f"const bits = '{tail}';", f"const algorithm = {join};"]
    return []


def wrapper(shape, name, function, body):
    params = {"argument": "data, algorithm", "default": f"data, algorithm = '{name}'",
              "bind": "algorithm, data"}.get(shape, "data")
    if shape == "class":
        return ["class Policy {", "  constructor(option) {", "    this.algorithm = option;",
                "  }", "  apply(data) {", indent(body, "    "), "  }", "}",
                f"function {function}(data) {{", f"  return new Policy('{name}').apply(data);", "}"]
    if shape == "closure":
        return ["function prepare(algorithm) {", "  return function run(data) {",
                indent(body, "    "), "  };", "}", f"const {function} = prepare('{name}');"]
    symbol = "compute" if shape == "bind" else function
    lines = [f"function {symbol}({params}) {{", indent(body, "  "), "}"]
    if shape == "bind":
        lines.append(f"const {function} = compute.bind(null, '{name}');")
    return lines


def render(index, plan, second):
    theme, function, worker, middle, config, library, shape, place, api, names, change, extras = plan
    name, spare, other = names
    if change == "retarget" and second:
        name = other
    intent = Intent(index)
    files = {theme[0] + ".js": records(theme)}
    entry = [f"const record = require('./{theme[0]}');", "const data = Buffer.from(record);", ""]
    local = place == "direct"
    code = entry if local else []
    using_fake = change == "replace" and second
    dependency = "./checksums" if using_fake else library
    binding = "checksums" if change == "replace" else "crypto"
    callee = f"{binding}.{api}"
    if shape == "destructure":
        code.append(f"const {{ {api}: mk }} = require('{library}');")
        callee = "mk"
    else:
        code.append(f"const {binding} = require('{dependency}');")
        if shape == "alias":
            code.append(f"const mk = {callee};")
            callee = "mk"
    if change == "replace":
        files["checksums.js"] = CHECKSUMS
    if shape == "config":
        files[config + ".js"] = settings(name)
        code.append(f"const settings = require('./{config}');")
    if shape in ("list", "map", "switch"):
        for key in apps.named(spare):
            intent.traits[key].add("string")
            intent.possible.add(key)
    argument = "this.algorithm" if shape == "class" else "algorithm"
    literal = shape in ("literal", "alias", "destructure", "inline")
    if literal:
        argument = f"'{name}'"
    body = selection(shape, name, spare) + operation(api, name, argument, callee)
    if shape == "inline":
        code.extend(body)
        result = "output"
    else:
        body.insert(0, "if (!data.length) throw new Error('Empty record');")
        body.append("return output;")
        code.extend(wrapper(shape, name, function, "\n".join(body)))
        if not local:
            code.extend(["", f"module.exports = {function};"])
            files[worker + ".js"] = module("\n".join(code))
            if place == "chain":
                files[middle + ".js"] = relay(worker, function)
            source = middle if place == "chain" else worker
            entry.append(f"const {function} = require('./{source}');")
        result = f"{function}(data, '{name}')" if shape == "argument" else f"{function}(data)"

    ids = apps.named(name or api) | apps.named(api)
    if using_fake:
        for key in ids:
            intent.traits[key].update(("string", "fake-api"))
    elif change == "stop" and second:
        result = "data.length"
        for key in ids:
            intent.traits[key].add("dead-call")
    else:
        level = None
        if not literal:
            level = "flow"
            if shape in ("config", "argument"):
                level = "flow-cross-file"
            if shape in ("parts", "template") and not name.startswith("aes-"):
                level = "constructed"
        fixed = apps.named(api)
        intent.flows = not literal and api not in ("scryptSync",)
        intent.used(fixed, place)
        intent.used(ids - fixed, place, level)
        if api in ("pbkdf2Sync", "hkdfSync", "scryptSync"):
            intent.hidden.add("hmac")
        if api == "scryptSync":
            intent.hidden.update(("pbkdf2", "sha256"))
        if name == "ed25519":
            intent.hidden.add("sha512")

    kind, label, reserve, bonus = extras
    if (kind in ("standby", "table") or change == "latent" or bonus) and (
        not local or binding != "crypto" or shape == "destructure"
    ):
        entry.append(f"const crypto = require('{library}');")
    entry.extend(decoy(kind, label, intent))
    if change == "latent":
        entry.append("function legacy(data) {")
        if second:
            entry.append(f"  return crypto.createHash('{reserve}').update(data).digest('hex');")
            intent.traits[reserve].add("dead-call")
        else:
            entry.append("  return data.length;")
        entry.append("}")
    if bonus:
        entry.append(f"const bucket = crypto.createHash('{bonus}').update(data).digest('hex');")
        intent.used({bonus}, "direct")
    variable = "ticket" if change == "equivalent" and second else "receipt"
    entry.extend(["", f"const {variable} = {result};",
                  f"if (!{variable}) throw new Error('Rejected {theme[1]}');",
                  f"module.exports = {{ result: {variable}, size: data.length" +
                  (", bucket" if bonus else "") + " };"])
    files["index.js"] = module("\n".join(entry))
    return files, intent.case(not using_fake)


def plans(rng):
    # All the key and cipher recipes get several pairs, even on a fresh seed.
    specials = list(KEYS) * 6 + [("createCipheriv", key) for key in CIPHERS] * 8
    rng.shuffle(specials)
    decoys = list(DECOYS) * 50
    rng.shuffle(decoys)
    for pair in range(600):
        change = ("retarget", "equivalent", "latent", "replace", "stop", "equivalent",
                  "latent", "retarget")[pair % 8]
        theme = rng.choice(THEMES)
        function = rng.choice(("stamp", "issue", "protect", "seal", "validate"))
        worker = rng.choice(("codec", "tokens", "proof", "policy"))
        middle = rng.choice(("service", "queue", "router"))
        config = rng.choice(("options", "config", "profiles"))
        library = rng.choice(("node:crypto", "crypto"))
        place = rng.choice(("direct", "cross-file", "chain"))
        name, other = rng.sample(HASHES, 2)
        shape = rng.choice(SHAPES)
        api = "createHash"
        if change in ("replace", "stop"):
            shape = "literal"
        elif change in ("equivalent", "latent") and specials and pair % 8 in (1, 6):
            api, name = specials.pop()
            shape = "literal"
            if api == "createCipheriv":
                shape = rng.choice(("literal", "argument", "option", "config", "map",
                                    "parts" if name.startswith("aes-") else "class"))
        elif pair % 3:
            api = rng.choice(("createHash", "createHmac", "hkdfSync", "pbkdf2Sync"))
            if api != "createHash":
                if shape in ("alias", "destructure"):
                    shape = "parts"
                name, other = rng.sample(("sha224", "sha256", "sha384", "sha512"), 2)
        if shape == "argument":
            place = "cross-file"
        if place == "direct" and shape == "literal" and change != "stop":
            shape = "inline"

        blocked = apps.named(api) | apps.named(name or "") | apps.named(other)
        if api in ("pbkdf2Sync", "hkdfSync", "scryptSync"):
            blocked.update(("hmac", "pbkdf2", "sha256"))
        if name == "ed25519":
            blocked.add("sha512")
        available = [key for key in HASHES[:6] if key not in blocked]
        rng.shuffle(available)
        spare, reserve = available[:2]
        if api == "createCipheriv" and shape == "map":
            spare = "chacha20-poly1305" if name == "rc4" else "rc4"
        blocked.update(apps.named(spare) | {reserve})
        kind = decoys.pop()
        if change == "latent" and shape in ("map", "switch", "list"):
            kind = None
        if kind in ("standby", "table", "import") and (change == "replace" or "scrypt" in blocked):
            kind = "comment"
        if kind == "name":
            choices = ("ecb", "ctr", "des", "rsa", "md5", "gcm")
        elif kind in ("local", "standby"):
            choices = HASHES[:6]
        else:
            choices = VOCABULARY
        label = rng.choice([key for key in choices if key not in blocked])
        bonus = reserve if change in ("retarget", "equivalent") and rng.randrange(3) == 0 else None
        yield (theme, function, worker, middle, config, library, shape, place, api,
               (name, spare, other), change, (kind, label, reserve, bonus))


def build(seed):
    built = {}
    for pair, plan in enumerate(plans(random.Random(f"{ID}/{seed}"))):
        for second in (0, 1):
            index = 2 * pair + second
            built[apps.project_name(ID, seed, index)] = render(index, plan, second)
    return built
