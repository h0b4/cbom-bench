"""Render the Java projects with a statement of intent for each.

A pair of twins shares one design. Every choice in it is keyed by the suite,
the seed, the pair and the name of the decision, so a twin repeats its
sibling's choices and differs only where its one change says so.

The seed picks the application, how many behaviours it has, which algorithm
each one runs, where the call sits, how the name reaches it, what dead code
and which look-alikes stand beside it, and every identifier.

The intent is a prediction. Answers and places come from the design. Whether a
token spells an algorithm is read back from the rendered text with a scanner
of this module's own, far simpler than the verifier's lexer.
"""

import hashlib
import re
from functools import lru_cache
from itertools import combinations

from ... import apps
from .. import javaapps as suite
from . import ID, ROOT, VOCABULARY

LIMIT = 6
HEX, SUBJECT = "@HEX@", "@SUBJECT@"
GSE = "java.security.GeneralSecurityException"
UTF8 = "java.nio.charset.StandardCharsets"
# Names the JCA accepts that no behaviour here asks for. A look-alike may still be handed one.
ACCEPTED = {
    "SHA1": (frozenset({"sha1"}), frozenset()), "SHA1withDSA": (frozenset({"dsa", "sha1"}), frozenset()),
    "SHA224withRSA": (frozenset({"rsa", "sha224"}), frozenset()),
    "SHA512withDSA": (frozenset({"dsa", "sha512"}), frozenset()),
    "SHA3-256withECDSA": (frozenset({"ec", "sha3_256"}), frozenset()),
}


def _table(text):
    rows = {}
    for line in text.strip().splitlines():
        name, _, rest = line.strip().partition(" ")
        ids, _, implied = rest.partition("|")
        rows[name] = (frozenset(ids.split()), frozenset(implied.split()))
    return rows


# What each behaviour may be asked to run: the JCA string, the ids it invokes
# and, after the bar, the ids it implies without the code naming them.
ALGORITHMS = {
    "digest": _table("""
        MD5 md5
        SHA-1 sha1
        SHA-224 sha224
        SHA-256 sha256
        SHA-384 sha384
        SHA-512 sha512
        SHA3-256 sha3_256
    """),
    "mac": _table("""
        HmacMD5 hmac md5
        HmacSHA1 hmac sha1
        HmacSHA224 hmac sha224
        HmacSHA256 hmac sha256
        HmacSHA384 hmac sha384
        HmacSHA512 hmac sha512
        HmacSHA3-256 hmac sha3_256
    """),
    "cipher": _table("""
        AES aes | ecb
        AES/ECB/PKCS5Padding aes ecb
        AES/CBC/PKCS5Padding aes cbc
        AES/CTR/NoPadding aes ctr
        AES/GCM/NoPadding aes gcm | ctr
        DES des | ecb
        DES/ECB/PKCS5Padding des ecb
        DES/CBC/PKCS5Padding des cbc
        DESede tdes | ecb
        DESede/ECB/PKCS5Padding tdes ecb
        DESede/CBC/PKCS5Padding tdes cbc
        RC4 rc4
        ARCFOUR rc4
        ChaCha20 chacha20
        ChaCha20-Poly1305 chacha20
    """),
    "kdf": _table("""
        PBKDF2WithHmacSHA1 pbkdf2 sha1 | hmac
        PBKDF2WithHmacSHA224 pbkdf2 sha224 | hmac
        PBKDF2WithHmacSHA256 pbkdf2 sha256 | hmac
        PBKDF2WithHmacSHA384 pbkdf2 sha384 | hmac
        PBKDF2WithHmacSHA512 pbkdf2 sha512 | hmac
    """),
    "keygen": _table("""
        AES aes
        HmacSHA256 hmac sha256
        HmacSHA512 hmac sha512
        ChaCha20 chacha20
        DES des
        DESede tdes
        ARCFOUR rc4
    """),
    "keypair": _table("""
        RSA rsa
        DSA dsa
        EC ec
        Ed25519 ed25519
        X25519 x25519
    """),
    "sign": _table("""
        MD5withRSA md5 rsa
        SHA1withRSA sha1 rsa
        SHA256withRSA sha256 rsa
        SHA384withRSA sha384 rsa
        SHA512withRSA sha512 rsa
        SHA3-256withRSA sha3_256 rsa
        SHA1withECDSA sha1 ec
        SHA224withECDSA sha224 ec
        SHA256withECDSA sha256 ec
        SHA384withECDSA sha384 ec
        SHA512withECDSA sha512 ec
        SHA224withDSA sha224 dsa
        SHA256withDSA sha256 dsa
        SHA384withDSA sha384 dsa
        Ed25519 ed25519 | sha512
    """),
    "agree": _table("""
        ECDH ec
        X25519 x25519
    """),
    "wrap": _table("""
        RSA rsa | ecb
        RSA/ECB/PKCS1Padding rsa | ecb
        RSA/ECB/OAEPWithSHA-1AndMGF1Padding rsa sha1 | ecb
        RSA/ECB/OAEPWithSHA-256AndMGF1Padding rsa sha256 | ecb sha1
    """),
}
KEY_BYTES = {"AES": 16, "DES": 8, "DESede": 24, "RC4": 16, "ARCFOUR": 16}
KEYGEN_GROUPS = (("AES", "HmacSHA256", "HmacSHA512", "ChaCha20"), ("DES", "DESede", "ARCFOUR"))
KEYPAIR_GROUPS = (("RSA", "DSA"), ("Ed25519", "X25519"))
KEYPAIR_BITS = {"RSA": 2048, "DSA": 2048, "EC": 256}


def ids(op, name):
    return ALGORITHMS[op][name][0]


def signer(name):
    """The key pair algorithm a signature or agreement needs."""
    for suffix, key in (("withRSA", "RSA"), ("withECDSA", "EC"), ("withDSA", "DSA"), ("ECDH", "EC")):
        if name.endswith(suffix):
            return key
    return name if name in ("Ed25519", "X25519") else "RSA"


def alternatives(op, name, bound=False):
    """Names the same code could run instead, with neither answer inside the other."""
    names = ALGORITHMS[op]
    if op == "cipher":
        same = [other for other in names if other.split("/")[0] == name.split("/")[0]]
    elif op in ("keygen", "keypair"):
        groups = KEYGEN_GROUPS if op == "keygen" else KEYPAIR_GROUPS
        same = [] if bound else [other for group in groups if name in group for other in group]
    elif op == "sign":
        same = [other for other in names if signer(other) == signer(name)]
    elif op == "agree":
        same = []
    else:
        same = list(names)
    mine = names[name][0]
    return [
        other for other in same
        if other != name and not names[other][0] <= mine and not mine <= names[other][0]
    ]


def _digest(alg, a, v, short, name):
    if short:
        return [f"return MessageDigest.getInstance({alg}).digest({a[0]});"]
    return [
        f"MessageDigest {v} = MessageDigest.getInstance({alg});",
        f"{v}.update({a[0]});",
        f"return {v}.digest();",
    ]


def _mac(alg, a, v, short, name):
    return [
        f"Mac {v} = Mac.getInstance({alg});",
        f"{v}.init(new SecretKeySpec({a[0]}, {v}.getAlgorithm()));",
        f"return {v}.doFinal({a[1]});",
    ]


def _cipher(alg, a, v, short, name):
    return [
        f"Cipher {v} = Cipher.getInstance({alg});",
        f'String family = {v}.getAlgorithm().split("/")[0];',
        f"{v}.init(Cipher.ENCRYPT_MODE, new SecretKeySpec({a[0]}, family));",
        f"return {v}.doFinal({a[1]});",
    ]


def _kdf(alg, a, v, short, name):
    return [
        f"SecretKeyFactory {v} = SecretKeyFactory.getInstance({alg});",
        f"PBEKeySpec spec = new PBEKeySpec({a[0]}, {a[1]}, 2048, 256);",
        f"return {v}.generateSecret(spec).getEncoded();",
    ]


def _keygen(alg, a, v, short, name):
    sized = [f"{v}.init(256);"] if name in KEYGEN_GROUPS[0] else []
    return [
        f"KeyGenerator {v} = KeyGenerator.getInstance({alg});",
        *sized,
        f"return {v}.generateKey().getEncoded().length;",
    ]


def _keypair(alg, a, v, short, name):
    sized = [f"{v}.initialize({KEYPAIR_BITS[name]});"] if name in KEYPAIR_BITS else []
    return [
        f"KeyPairGenerator {v} = KeyPairGenerator.getInstance({alg});",
        *sized,
        f"return {v}.generateKeyPair();",
    ]


def _sign(alg, a, v, short, name):
    return [
        f"Signature {v} = Signature.getInstance({alg});",
        f"{v}.initSign({a[0]}.getPrivate());",
        f"{v}.update({a[1]});",
        f"return {v}.sign();",
    ]


def _agree(alg, a, v, short, name):
    return [
        f"KeyAgreement {v} = KeyAgreement.getInstance({alg});",
        f"{v}.init({a[0]}.getPrivate());",
        f"{v}.doPhase({a[1]}.getPublic(), true);",
        f"return {v}.generateSecret();",
    ]


def _wrap(alg, a, v, short, name):
    return [
        f"Cipher {v} = Cipher.getInstance({alg});",
        f"{v}.init(Cipher.ENCRYPT_MODE, {a[0]}.getPublic());",
        f"return {v}.doFinal({a[1]});",
    ]


def _op(service, ret, params, imports, body, word, methods, classes, locals_, labels, show):
    return {
        "service": service, "ret": ret, "params": params, "imports": imports, "body": body,
        "word": word, "methods": methods, "classes": classes, "locals": locals_,
        "labels": labels, "show": show,
    }


KEYPAIR = "java.security.KeyPair"
OPS = {
    "digest": _op(
        "MessageDigest", "byte[]", (("byte[]", ("data", "content", "input")),),
        ("java.security.MessageDigest",), _digest, "DIGEST",
        ("fingerprint", "contentId", "summarize", "stampOf"),
        ("Fingerprints", "ContentIds", "Summaries"), ("md", "hasher", "engine"),
        ("fingerprint", "content id", "summary"), HEX + "({0})",
    ),
    "mac": _op(
        "Mac", "byte[]", (("byte[]", ("secret", "sharedKey")), ("byte[]", ("message", "payload"))),
        ("javax.crypto.Mac", "javax.crypto.spec.SecretKeySpec"), _mac, "TAG",
        ("tagFor", "authenticate", "markRequest", "sealOf"),
        ("Tagger", "Authenticator", "RequestMarker"), ("mac", "tagger"),
        ("tag", "request tag", "seal"), HEX + "({0})",
    ),
    "cipher": _op(
        "Cipher", "byte[]", (("byte[]", ("key", "rawKey")), ("byte[]", ("plain", "clear"))),
        ("javax.crypto.Cipher", "javax.crypto.spec.SecretKeySpec"), _cipher, "CIPHER",
        ("encrypt", "protect", "lockUp", "sealBody"),
        ("Vault", "Sealer", "BlobLock"), ("cipher", "engine"),
        ("sealed bytes", "locked bytes", "protected bytes"), "{0}.length",
    ),
    "kdf": _op(
        "SecretKeyFactory", "byte[]", (("char[]", ("passphrase", "phrase")), ("byte[]", ("salt", "seasoning"))),
        ("javax.crypto.SecretKeyFactory", "javax.crypto.spec.PBEKeySpec"), _kdf, "KDF",
        ("derive", "stretch", "expandPhrase"),
        ("KeyDeriver", "Stretcher", "PhraseKeys"), ("factory", "deriver"),
        ("derived", "stretched", "master"), HEX + "({0})",
    ),
    "keygen": _op(
        "KeyGenerator", "int", (), ("javax.crypto.KeyGenerator",), _keygen, "KEY",
        ("freshKeySize", "mintKey", "newKeyLength"),
        ("KeyMint", "KeyFoundry", "KeyDesk"), ("generator", "minter"),
        ("fresh key bytes", "new key length"), "{0}",
    ),
    "keypair": _op(
        "KeyPairGenerator", "KeyPair", (), ("java.security.KeyPairGenerator", KEYPAIR), _keypair,
        "PAIR", ("newPair", "issuePair", "freshIdentity"),
        ("PairFactory", "IdentityIssuer", "PairDesk"), ("generator", "maker"),
        ("pair format", "identity format"), "{0}.getPublic().getFormat()",
    ),
    "sign": _op(
        "Signature", "byte[]", (("KeyPair", ("pair", "identity")), ("byte[]", ("document", "manifest"))),
        ("java.security.Signature", KEYPAIR), _sign, "SIGNING",
        ("signOff", "attest", "endorse"),
        ("Attestor", "Endorser", "Notary"), ("signer", "engine"),
        ("signed", "endorsed"), "({0}.length > 0)",
    ),
    "agree": _op(
        "KeyAgreement", "byte[]", (("KeyPair", ("mine", "local")), ("KeyPair", ("theirs", "remote"))),
        ("javax.crypto.KeyAgreement", KEYPAIR), _agree, "EXCHANGE",
        ("handshake", "agreeOn", "sharedWith"),
        ("Handshake", "Exchange", "PeerLink"), ("agreement", "exchange"),
        ("shared bytes", "agreed bytes"), "{0}.length",
    ),
    "wrap": _op(
        "Cipher", "byte[]", (("KeyPair", ("pair", "recipient")), ("byte[]", ("material", "inner"))),
        ("javax.crypto.Cipher", KEYPAIR), _wrap, "WRAP",
        ("wrapKey", "enclose", "envelopeFor"),
        ("KeyWrapper", "Encloser", "KeyEnvelope"), ("cipher", "wrapper"),
        ("wrapped bytes", "enclosed bytes"), "{0}.length",
    ),
}

# How the name reaches the call: the source of the string, whether its tokens
# live where it is used or in another class, and whether it is fetched at the
# call or handed down as an argument. None is decided per project.
SHAPES = (
    ("literal", "use", "inline"),
    ("literal", "use", "param"),
    ("literal", "other", "inline"),
    ("local", "use", "inline"),
    ("const", "use", "inline"),
    ("const", "other", "inline"),
    ("const", "other", "param"),
    ("map", None, None),
    ("switch", None, None),
    ("enum", "other", None),
    ("config", "other", "param"),
    ("builder", "other", "param"),
    ("concat", None, None),
    ("format", None, None),
    ("join", None, None),
    ("sbuilder", None, None),
    ("chars", None, None),
    ("parts", None, None),
    ("reverse", None, None),
    ("strategy", "use", "inline"),
)
KINDS = ("retarget", "lookalike", "unlink", "equivalent", "latent")
SELECTS = ("map", "switch", "enum")
CARRIERS = ("config", "builder")
SECONDARY = (
    ("literal", "inline"), ("literal", "inline"), ("literal", "inline"), ("local", "inline"),
    ("const", "inline"), ("literal", "param"), ("concat", "inline"), ("parts", "inline"),
)
SINGLE = tuple(((op,), 0) for op in ("digest", "mac", "cipher", "kdf", "keygen", "keypair"))
DUO = (
    ("digest", "mac"), ("digest", "cipher"), ("mac", "cipher"), ("kdf", "digest"),
    ("mac", "keygen"), ("digest", "keypair"), ("cipher", "keygen"), ("mac", "kdf"),
)
BOUND = (("keypair", "sign"), ("keypair", "agree"), ("keypair", "wrap"))
FAKEABLE = ("digest", "mac", "cipher")
_ANY = (
    SINGLE + SINGLE
    + tuple((ops, lead) for ops in DUO for lead in (0, 1))
    + tuple((ops, lead) for ops in BOUND for lead in (0, 1))
    + ((("kdf", "cipher"), 0), (("kdf", "cipher"), 1), (("keypair", "sign"), 1))
)
RECIPES = {
    "equivalent": _ANY,
    "latent": _ANY,
    "retarget": tuple(
        (ops, lead) for ops, lead in _ANY
        if ops[lead] != "agree" and not (ops in BOUND and lead == 0)
    ),
    "lookalike": tuple((ops, lead) for ops, lead in _ANY if ops[lead] in FAKEABLE),
    "unlink": tuple((ops, 0) for ops in DUO + BOUND + BOUND + (("kdf", "cipher"), ("cipher", "digest"))),
}
PLACES = ("inline", "wrapper", "other", "other", "other", "chain", "chain")
DECOYS = (
    "comment-line", "comment-doc", "comment-block", "string-const", "string-table",
    "string-log", "identifier", "identifier", "identifier", "fake-class", "fake-method",
    "fake-call",
)

# Application themes: a sentence, the model class, its three fields with a
# sample value each, and a predicate over the number.
THEMES = (
    ("Issues and checks console sessions for the operations team.", "Session",
     ("user", "mira"), ("ttlMinutes", 45), ("realm", "console"), "isShortLived", 60),
    ("Mirrors a working folder to the team share.", "SyncJob",
     ("folder", "reports/q3"), ("fileCount", 128), ("target", "share-eu"), "isLarge", 100),
    ("Calls the billing partner and keeps what came back.", "ApiCall",
     ("route", "/v2/invoices"), ("attempt", 2), ("tenant", "acme"), "isRetry", 1),
    ("Packs nightly snapshots and notes where they went.", "Snapshot",
     ("volume", "db-primary"), ("generation", 17), ("site", "north"), "isRecent", 10),
    ("Checks a customer license before the app starts.", "License",
     ("holder", "Northwind Ltd"), ("seats", 25), ("edition", "team"), "isSmall", 50),
    ("Checks inbound webhook deliveries before they are queued.", "Delivery",
     ("topic", "orders.created"), ("sequence", 3), ("origin", "eu-west"), "isReplay", 1),
    ("Keeps shopping sessions between page loads.", "CartSession",
     ("shopper", "u-20417"), ("items", 4), ("region", "emea"), "isBusy", 3),
    ("Caches build artifacts for the integration fleet.", "Artifact",
     ("coordinate", "core-lib:4.2.0"), ("revision", 9), ("channel", "stable"), "isPatched", 1),
    ("Ships application logs to the collector in batches.", "LogBatch",
     ("stream", "checkout"), ("lineCount", 512), ("host", "app-07"), "isHeavy", 256),
    ("Stores service settings for the deployment tooling.", "SettingEntry",
     ("path", "billing/api"), ("version", 6), ("owner", "platform"), "isRevised", 1),
    ("Publishes package releases to the internal index.", "Release",
     ("name", "report-kit"), ("build", 311), ("track", "beta"), "isLate", 300),
    ("Books card payments handed over by the checkout.", "Payment",
     ("merchant", "m-88213"), ("cents", 4599), ("currency", "EUR"), "isLarge", 10000),
    ("Enrolls field devices into the fleet inventory.", "Device",
     ("serial", "FD-00917"), ("slot", 12), ("fleet", "harbor"), "isSpare", 8),
    ("Moves job envelopes between the worker queues.", "Envelope",
     ("queue", "thumbnails"), ("priority", 5), ("sender", "web-2"), "isUrgent", 4),
    ("Prepares outgoing documents for the archive.", "Document",
     ("title", "Q3 supplier terms"), ("pages", 14), ("author", "legal"), "isLong", 10),
    ("Keeps team notes behind a shared passphrase.", "NoteItem",
     ("label", "router admin"), ("revision", 2), ("folder", "infra"), "isEdited", 1),
)
PACKAGES = {
    "site": ("core", "security", "internal", "engine"),
    "relay": ("service", "flow", "app"),
    "provider": ("config", "settings", "policy"),
    "model": ("model", "domain"),
    "util": ("util", "support"),
}
RELAYS = ("Pipeline", "Coordinator", "Dispatcher", "Workflow")
RELAY_METHODS = ("handle", "process", "submit", "carryOut")
PROVIDERS = ("Settings", "Defaults", "Profiles", "Catalog")
REGIONS = ("eu-central", "us-east", "ap-south")
CARRIER_NAMES = ("Options", "Profile", "Plan")
GRADES = ("LEGACY", "STANDARD", "STRICT", "PARTNER", "ARCHIVE")
PURPOSES = ("standard", "legacy", "partner", "archive", "internal")
NAME_VARS = ("algorithm", "scheme", "variant", "flavor", "choice")
NAME_PARAMS = ("algorithm", "scheme", "transformation", "kind")
CONST_WORDS = ("ALGORITHM", "SCHEME", "VARIANT", "DEFAULT")
BITS_VARS = ("bits", "width", "strength")
STRATEGY = (("Standard", "Legacy"), ("Strict", "Compat"), ("Primary", "Fallback"))
ROLE = {
    "digest": "Hasher", "mac": "Marker", "cipher": "Locker", "kdf": "Deriver",
    "keygen": "KeySource", "keypair": "PairSource", "sign": "Endorsing",
    "agree": "Linking", "wrap": "Enclosing",
}
LOOKALIKES = ("ChecksumRegistry", "CodecRegistry", "ChecksumCatalog", "QuickSums")
SECRETS = ("hx-dev-7731-kline", "local-only-4c1f-test", "staging-2291-blue")
PHRASES = ("correct horse battery", "winter-harbor-42", "tangerine-quill-9")
SALTS = ("pepper-0417", "grain-2206", "mint-8813")
COMMENTS = (
    "TODO: drop the {x} path once the old agents are retired",
    "{x} values from the previous release are ignored here",
    "The partner feed still labels rows with {x}; nothing here computes it",
    "See OPS-{n}: {x} was removed from the gateway last year",
    "Unlike the {x} variant this keeps the original header",
)
MESSAGES = (
    "{x} is rejected by the upstream gateway",
    "legacy {x} rows are skipped",
    "audit: {x} entries found in the old export",
    "import note: columns tagged {x} are informational",
)
SPELLINGS = {
    "md5": ("MD5", "md5"), "sha1": ("SHA-1", "SHA1", "sha1"), "sha224": ("SHA-224",),
    "sha256": ("SHA-256", "sha256"), "sha384": ("SHA-384",), "sha512": ("SHA-512", "sha512"),
    "sha3_256": ("SHA3-256",), "hmac": ("HMAC", "hmac"), "aes": ("AES", "AES-256"),
    "des": ("DES",), "tdes": ("3DES", "TripleDES", "DESede"), "rc4": ("RC4", "ARCFOUR"),
    "chacha20": ("ChaCha20",), "ecb": ("ECB",), "cbc": ("CBC",), "ctr": ("CTR",),
    "gcm": ("GCM",), "rsa": ("RSA", "RSA-2048"), "dsa": ("DSA",),
    "ec": ("ECDSA", "secp256r1", "P-256"), "ed25519": ("Ed25519",), "x25519": ("X25519",),
    "pbkdf2": ("PBKDF2",),
}
IDENTIFIERS = {
    "md5": ("md5Column", "md5Cache"), "sha1": ("sha1Ref", "gitSha1"), "sha224": ("sha224Lane",),
    "sha256": ("sha256Column", "imageSha256"), "sha384": ("sha384Slot",),
    "sha512": ("sha512Field",), "sha3_256": ("sha3_256Tag",), "hmac": ("hmacHeader",),
    "aes": ("aesZone",), "des": ("desLabel", "des"), "tdes": ("tripleDesSlots",),
    "rc4": ("rc4Slot",), "chacha20": ("chacha20Lane",), "ecb": ("ecbRate",),
    "cbc": ("cbcChannel",), "ctr": ("ctr", "ctrSamples"), "gcm": ("gcmToken",),
    "rsa": ("rsaRegion",), "dsa": ("dsaOffice",), "ec": ("ecZone",),
    "ed25519": ("ed25519Slot",), "x25519": ("x25519Lane",), "pbkdf2": ("pbkdf2Rounds",),
}
STEMS = {
    "sha3_256": "sha3_256", "tdes": "tripleDes",
    **{name: name for name in VOCABULARY if name not in ("sha3_256", "tdes")},
}
FAKE_SUFFIXES = ("Hex", "Tag", "Sum", "Of")
QUICK = ("quickSum", "rollup", "bucketOf")
OTHER_SUMS = ("CRC32", "Adler-32", "FNV-1a")


@lru_cache(maxsize=None)
def named(text):
    return frozenset(apps.named(text))


def spelled(texts):
    found = set()
    for text in texts:
        found |= named(text)
    return found


_SCAN = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|[A-Za-z_]\w*|\d\w*',
    re.S,
)
_UNQUOTE = re.compile(r"\\(.)")


def scan(text):
    """Comments, string values and words of Java text, by one flat pattern."""
    comments, strings, words = [], [], []
    for match in _SCAN.finditer(text):
        piece = match[0]
        if piece[0] == "/":
            comments.append(piece)
        elif piece[0] == '"':
            strings.append(
                _UNQUOTE.sub(lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), piece[1:-1])
            )
        elif piece[0].isalpha() or piece[0] == "_":
            words.append(piece)
    return comments, strings, words


def q(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def lower(name):
    return name[0].lower() + name[1:]


def cuts(name):
    """Ways to write a name as a prefix, a number and a suffix."""
    if "/" in name:
        return []
    return [
        (name[: match.start()], match[0], name[match.end():])
        for match in re.finditer(r"\d+", name)
        if match.start() and not match[0].startswith("0")
    ]


def natural(name):
    """A name cut where a reader would: after a separator, before a number."""
    pieces = []
    for piece in re.findall(r"[A-Za-z]+|\d+|[^A-Za-z\d]+", name):
        if pieces and not piece[0].isalnum():
            pieces[-1] += piece
        else:
            pieces.append(piece)
    return pieces if len(pieces) > 1 else None


@lru_cache(maxsize=None)
def splits(name):
    """The cuts of a name into the fewest parts none of which spells anything."""
    for count in (2, 3, 4):
        found = [
            parts
            for marks in combinations(range(1, len(name)), count - 1)
            for parts in [tuple(name[a:b] for a, b in zip((0, *marks), (*marks, len(name))))]
            if not any(named(part) for part in parts)
        ]
        if found:
            return tuple(found)
    raise RuntimeError(f"no clean cut of {name}")


def fits(source, name):
    if source in ("concat", "format"):
        return bool(cuts(name))
    if source == "join":
        return "/" in name or "-" in name
    if source == "reverse":
        return not named(name[::-1])
    return True


class Pick:
    """One answer per named decision, whatever was asked before it."""

    def __init__(self, root):
        self.root = root

    def number(self, key, bound):
        digest = hashlib.sha256(f"{self.root}/{key}".encode()).digest()
        return int.from_bytes(digest[:8], "big") % bound

    def of(self, key, options):
        options = tuple(options)
        return options[self.number(key, len(options))]

    def chance(self, key, percent):
        return self.number(key, 100) < percent

    def some(self, key, options, count):
        ranked = sorted(options, key=lambda option: self.number(f"{key}/{option}", 1 << 60))
        return ranked[:count]


class Unit:
    """One Java file: a type, its members and the imports they need."""

    def __init__(self, package, name, header, doc=()):
        self.package, self.name, self.header, self.doc = package, name, header, list(doc)
        self.imports, self.constants, self.fields = set(), [], []
        self.blocks, self.methods = [], []

    @property
    def path(self):
        return f"{ROOT}/{self.package.replace('.', '/')}/{self.name}.java"

    def use(self, other):
        if other.package != self.package:
            self.imports.add(f"{other.package}.{other.name}")
        return other.name

    def needs(self, *names):
        self.imports.update(names)

    def field(self, line):
        if line not in self.fields:
            self.fields.append(line)

    def render(self):
        groups = []
        if self.constants:
            last = len(self.constants) - 1
            groups.append(
                [line + (";" if index == last else ",") for index, line in enumerate(self.constants)]
            )
        if self.fields:
            groups.append(self.fields)
        groups += self.blocks
        for doc, signature, body in self.methods:
            if body is None:
                groups.append([*doc, signature + ";"])
            else:
                groups.append([*doc, signature + " {", *("    " + line for line in body), "}"])
        lines = [f"package {self.package};", ""]
        if self.imports:
            lines += [f"import {name};" for name in sorted(self.imports)] + [""]
        lines += self.doc + [self.header + " {"]
        for index, group in enumerate(groups):
            if index:
                lines.append("")
            lines += ["    " + line for line in group]
        lines.append("}")
        return "\n".join(lines) + "\n"


class Builder:
    """One project of a pair. ``twin`` is 0 for the first and 1 for its sibling."""

    def __init__(self, seed, pair, twin, names, combo):
        self.pick = Pick(f"{ID}/{seed}/{pair}")
        self.twin, self.names, self.name = twin, names, names[twin]
        self.kind, self.shape = combo
        self.units, self.taken, self.need = {}, set(), []
        self.lone, self.declared, self.events, self.literals = [], [], [], []
        self.work, self.extra, self.closing = [], [], []
        self.docs, self.block_doc = [], []
        self.pair_call = self.derived = self.fake = None
        self.main = self.unit("", "Main")
        self.main.blocks.append(["private Main() {", "}"])

    # Units and names.

    def unit(self, sub, name, header=None, doc=()):
        if name not in self.units:
            package = f"{self.name}.{sub}" if sub else self.name
            self.units[name] = Unit(package, name, header or f"public final class {name}", doc)
            self.declared += [name] + ([sub] if sub else [])
        return self.units[name]

    def room(self):
        """Files still free. The look-alike class keeps one place in both twins."""
        held = self.kind == "lookalike" or self.fake is not None
        others = sum(unit is not self.fake for unit in self.units.values())
        return LIMIT - others - held

    def method(self, unit, name, signature, body, doc=()):
        self.declared.append(name)
        unit.methods.append((list(doc), signature, None if body is None else list(body)))

    def fresh(self, name):
        """A name no other variable of ``main`` has."""
        candidate, count = name, 1
        while candidate in self.taken:
            count += 1
            candidate = f"{name}{count}"
        self.taken.add(candidate)
        return candidate

    def distinct(self, key, options):
        """A keyed choice among the names ``main`` does not hold yet."""
        free = [option for option in options if option not in self.taken] or [self.fresh(options[0])]
        name = self.pick.of(key, free)
        self.taken.add(name)
        return name

    def arg(self, text):
        """A string literal that is one whole argument of a call."""
        self.lone.append(text)
        return q(text)

    def package(self, role):
        return self.pick.of(f"package/{role}", PACKAGES[role])

    def input(self, kind):
        """A value ``main`` prepares once, such as the bytes of its subject."""
        if kind not in self.need:
            if kind.startswith("key"):
                self.input("secret")
            self.need.append(kind)
        return {"data": "body", "secret": "secret", "phrase": "passphrase", "salt": "salt"}.get(kind, kind)

    # The design: every decision both twins share.

    def design(self):
        pick = self.pick
        self.theme = pick.of("theme", THEMES)
        source, home, origin = self.shape
        ops, lead = pick.of(f"recipe/{self.kind}", RECIPES[self.kind])
        bound = ops in BOUND
        chosen, others = {}, set()
        follower = 1 - lead if len(ops) == 2 else None
        if follower is not None and not (bound and follower == 0):
            pool = sorted(ALGORITHMS[ops[follower]])
            if bound and pick.chance("follower/own", 85):
                # The follower fixes the key pair. Mostly keep one that leaves a trace of its own.
                pool = [name for name in pool if ids(ops[1], name) - ids("keypair", signer(name))] or pool
            chosen[follower] = pick.of("follower", pool)
            others |= ids(ops[follower], chosen[follower])
            if bound:
                chosen[0] = signer(chosen[1])
        alt = None
        if lead not in chosen:
            if bound:
                # The key pair follows the leading signature, agreement or wrap.
                names = ALGORITHMS[ops[1]]
                extra = {name: ids("keypair", signer(name)) for name in names}
            else:
                names = ALGORITHMS[ops[lead]]
                extra = {name: others for name in names}
            op = ops[lead]
            fitting = [name for name in sorted(names) if fits(source, name)] or sorted(names)
            own = fitting
            if self.kind != "equivalent" or pick.chance("lead/own", 85):
                own = [name for name in fitting if names[name][0] - extra[name]] or fitting
            if self.kind == "retarget":
                choices = [
                    (name, other)
                    for name in fitting
                    for other in alternatives(op, name)
                    if names[name][0] - extra[name] - names[other][0]
                    and names[other][0] - extra[other] - names[name][0]
                    and (source in SELECTS + ("strategy",) or fits(source, other))
                    and (not bound or signer(name) == signer(other))
                ]
                if choices:
                    chosen[lead], alt = pick.of("lead", choices)
            if lead not in chosen:
                chosen[lead] = pick.of("lead", own)
            if bound:
                chosen[0] = signer(chosen[1])
        if self.kind == "retarget" and alt is None:
            self.kind = "equivalent"
        if not fits(source, chosen[lead]):
            source = "parts"
        # Where each call sits.
        behaviours = []
        for index, op in enumerate(ops):
            spec, tag = OPS[op], f"b{index}"
            primary = index == lead
            unlinked = self.kind == "unlink" and index == 1
            twice = op == "keypair" and "agree" in ops
            if primary:
                b_source, b_home, b_origin = source, home, origin
                if b_source == "strategy":
                    place = "strategy"
                else:
                    place = pick.of(f"{tag}/place", PLACES)
                    if twice and place == "inline":
                        place = "wrapper"
                if b_home is None:
                    b_home = pick.of(f"{tag}/home", ("use", "other"))
                if b_origin is None:
                    b_origin = pick.of(f"{tag}/origin", ("inline", "inline", "param"))
            elif unlinked:
                b_source, b_home, b_origin = "literal", "use", "inline"
                place = pick.of(f"{tag}/place", ("wrapper", "other", "other"))
            else:
                b_source, b_origin = pick.of(f"{tag}/source", SECONDARY)
                b_home = "use"
                if not fits(b_source, chosen[index]):
                    b_source = "literal"
                place = pick.of(f"{tag}/place", ("inline", "wrapper", "other", "other"))
                if twice and place == "inline":
                    place = "wrapper"
            name = chosen[index]
            behaviour = {
                "op": op, "tag": tag, "alg": name, "alt": alt if primary else None,
                "primary": primary, "linked": not (unlinked and self.twin),
                "source": b_source, "home": b_home, "origin": b_origin, "place": place,
                "class": pick.of(f"{tag}/class", spec["classes"]),
                "static": pick.chance(f"{tag}/static", 60),
                "short": pick.chance(f"{tag}/short", 40),
                "local": pick.of(f"{tag}/local", spec["locals"]),
                "params": [(kind, pick.of(f"{tag}/param{n}", pool)) for n, (kind, pool) in enumerate(spec["params"])],
                "label": pick.of(f"{tag}/label", spec["labels"]),
                "result": pick.of(f"{tag}/result", ("result", "output", "outcome")),
            }
            methods = spec["methods"]
            turn = pick.number(f"{tag}/method", len(methods))
            behaviour["method"] = methods[turn]
            behaviour["renamed"] = methods[(turn + 1) % len(methods)]
            if b_source in SELECTS or place == "strategy":
                spare = [other for other in sorted(ALGORITHMS[op]) if other not in (name, alt)]
                if op == "cipher":
                    spare = [other for other in spare if other.split("/")[0] == name.split("/")[0]] or spare
                fresh = [other for other in spare if ids(op, other) - ids(op, name) - others] or spare
                extras = pick.some(f"{tag}/entries", fresh, 1 + pick.number(f"{tag}/extra", 2))
                entries = [name] + ([alt] if alt else []) + extras
                behaviour["entries"] = pick.some(f"{tag}/order", entries, len(entries))
                behaviour["spare"] = alt or extras[0]
            behaviours.append(behaviour)
        self.behaviours, self.lead = behaviours, behaviours[lead]
        self.change = None
        if self.kind == "equivalent":
            options = ["rename", "rename", "reorder"]
            if self.lead["source"] == "literal" and self.lead["place"] != "strategy":
                if self.lead["home"] == "use" and self.lead["origin"] == "inline":
                    options += ["extract", "extract"]
            self.change = pick.of("change", options)
            if self.change == "rename" and self.lead["place"] == "inline":
                # No method to rename when the call sits in main itself.
                self.change = "reorder"
        # Code that names an algorithm and never runs.
        self.dead = None
        mentioned = set()
        for behaviour in behaviours:
            for name in (behaviour["alg"], behaviour["alt"], *behaviour.get("entries", ())):
                if name:
                    mentioned |= ids(behaviour["op"], name)
        if self.kind == "latent" or (self.lead["place"] != "strategy" and pick.chance("dead", 22)):
            hosted = self.lead["place"] not in ("inline", "strategy") and OPS[self.lead["op"]]["ret"] == "byte[]"
            style = "branch" if hosted and pick.chance("dead/style", 45) else "method"
            op = self.lead["op"] if style == "branch" else pick.of("dead/op", FAKEABLE)
            names = ALGORITHMS[op]
            unseen = [name for name in sorted(names) if names[name][0] - mentioned] or sorted(names)
            name = pick.of("dead/alg", unseen)
            apart = [
                other for other in unseen
                if other != name and names[other][0] - mentioned != names[name][0] - mentioned
            ]
            change = pick.of("dead/change", ("retarget", "comment")) if apart else "comment"
            self.dead = {
                "style": style, "op": op, "alg": name, "change": change,
                "alt": pick.of("dead/alt", apart) if apart else None,
                "where": pick.of("dead/where", ("main", "site")),
                "method": pick.of("dead/method", ("legacyPath", "oldRoute", "compatMode", "previousScheme")),
                "flag": pick.of("dead/flag", ("COMPAT", "LEGACY_MODE", "OLD_AGENTS")),
                "params": [(kind, pool[0]) for kind, pool in OPS[op]["params"]],
            }
            for other in (name, self.dead["alt"]):
                if other:
                    mentioned |= names[other][0] | names[other][1]
        for behaviour in behaviours:
            for name in (behaviour["alg"], behaviour["alt"], *behaviour.get("entries", ())):
                if name:
                    mentioned |= ALGORITHMS[behaviour["op"]][name][1]
        # Look-alikes for algorithms neither twin has anything to do with.
        self.reserved = mentioned | named(self.names[0]) | named(self.names[1])
        absent = [name for name in VOCABULARY if name not in self.reserved]
        targets = pick.some("decoy", absent, pick.of("decoys", (0, 1, 1, 1, 2, 2)))
        self.decoys = [
            {
                "id": target, "kind": pick.of(f"decoy{n}/kind", DECOYS), "tag": f"decoy{n}",
                "spelling": pick.of(f"decoy{n}/spelling", SPELLINGS[target]),
            }
            for n, target in enumerate(targets)
        ]

    # How the name of an algorithm reaches its call.

    def local(self, unit, name):
        return self.fresh(name) if unit is self.main else name

    def construct(self, behaviour, unit, now):
        """Lines to run first and an expression that builds the name from parts."""
        pick, tag, kind = self.pick, behaviour["tag"], behaviour["source"]
        word = OPS[behaviour["op"]]["word"]
        if kind in ("concat", "format"):
            options = cuts(now)
            prefix, digits, suffix = options[pick.number(f"{tag}/cut", len(options))]
            pre = []
            if pick.chance(f"{tag}/bits", 50):
                bits = f"{word}_BITS"
                unit.field(f"private static final int {bits} = {digits};")
            else:
                bits = self.local(unit, pick.of(f"{tag}/bitsname", BITS_VARS))
                pre = [f"int {bits} = {digits};"]
            if kind == "format":
                return pre, f"String.format({self.arg(prefix + '%d' + suffix)}, {bits})"
            return pre, f"{q(prefix)} + {bits}" + (f" + {q(suffix)}" if suffix else "")
        if kind == "join":
            separator = "/" if "/" in now else "-"
            parts = ", ".join(self.arg(part) for part in now.split(separator))
            return [], f"String.join({self.arg(separator)}, {parts})"
        if kind == "sbuilder":
            parts = natural(now) or pick.of(f"{tag}/split", splits(now))
            if pick.chance(f"{tag}/chained", 50):
                appended = "".join(f".append({self.arg(part)})" for part in parts)
                return [], f"new StringBuilder(){appended}.toString()"
            buffer = self.local(unit, "buffer")
            pre = [f"StringBuilder {buffer} = new StringBuilder();"]
            pre += [f"{buffer}.append({self.arg(part)});" for part in parts]
            return pre, f"{buffer}.toString()"
        if kind == "chars":
            letters = ", ".join(f"'{letter}'" for letter in now)
            maker = pick.of(f"{tag}/chars", ("new String", "String.valueOf"))
            return [], f"{maker}(new char[] {{{letters}}})"
        if kind == "reverse":
            return [], f"new StringBuilder({self.arg(now[::-1])}).reverse().toString()"
        parts = pick.of(f"{tag}/split", splits(now))
        style = pick.of(f"{tag}/partstyle", ("plus", "concat", "fields"))
        if style == "plus":
            return [], " + ".join(q(part) for part in parts)
        if style == "concat":
            return [], q(parts[0]) + "".join(f".concat({self.arg(part)})" for part in parts[1:])
        names = [f"{word}_{label}" for label in ("HEAD", "BODY", "TAIL", "END")][: len(parts)]
        for name, part in zip(names, parts):
            unit.field(f"private static final String {name} = {q(part)};")
        return [], " + ".join(names)

    def source(self, behaviour, here, home, now):
        """Lines to run first, the expression for the name in ``here``, and whether it is a literal."""
        pick, tag, kind = self.pick, behaviour["tag"], behaviour["source"]
        word = OPS[behaviour["op"]]["word"]
        stem = word.lower()
        ref = "" if home is here else here.use(home) + "."
        if kind == "literal" and home is here:
            return [], q(now), True
        if kind == "local":
            name = self.local(here, pick.of(f"{tag}/name", NAME_VARS))
            return [f"String {name} = {q(now)};"], name, False
        if kind == "const":
            name = f"{word}_{pick.of(f'{tag}/const', CONST_WORDS)}"
            access = "private" if home is here else "public"
            home.field(f"{access} static final String {name} = {q(now)};")
            return [], ref + name, False
        if kind == "map":
            entries = behaviour["entries"]
            table = f"{word}_{pick.of(f'{tag}/table', ('TABLE', 'CHOICES', 'BY_PURPOSE'))}"
            keys = pick.some(f"{tag}/keys", PURPOSES, len(entries))
            home.needs("java.util.Map", "java.util.HashMap")
            home.field(f"private static final Map<String, String> {table} = new HashMap<>();")
            puts = [f"    {table}.put({self.arg(key)}, {self.arg(entry)});" for key, entry in zip(keys, entries)]
            home.blocks.append(["static {", *puts, "}"])
            method = f"{stem}For"
            self.method(home, method, f"public static String {method}(String purpose)", [f"return {table}.get(purpose);"])
            return [], f"{ref}{method}({self.arg(keys[entries.index(now)])})", False
        if kind == "switch":
            entries = behaviour["entries"]
            method = f"{stem}ByTier"
            if pick.chance(f"{tag}/arrow", 50):
                keys = pick.some(f"{tag}/keys", PURPOSES, len(entries))
                body = ["return switch (tier) {"]
                body += [f"    case {q(key)} -> {q(entry)};" for key, entry in zip(keys[:-1], entries[:-1])]
                body += [f"    default -> {q(entries[-1])};", "};"]
                self.method(home, method, f"public static String {method}(String tier)", body)
                return [], f"{ref}{method}({self.arg(keys[entries.index(now)])})", False
            body = ["switch (tier) {"]
            for number, entry in enumerate(entries[:-1], 1):
                body += [f"    case {number}:", f"        return {q(entry)};"]
            body += ["    default:", f"        return {q(entries[-1])};", "}"]
            self.method(home, method, f"public static String {method}(int tier)", body)
            return [], f"{ref}{method}({entries.index(now) + 1})", False
        if kind == "enum":
            entries = behaviour["entries"]
            name = f"{word.title()}{pick.of(f'{tag}/enum', ('Grade', 'Tier', 'Level'))}"
            enum = self.unit(self.package("provider"), name, f"public enum {name}")
            grades = pick.some(f"{tag}/grades", GRADES, len(entries))
            field = pick.of(f"{tag}/field", ("label", "scheme", "code"))
            enum.constants = [f"{grade}({self.arg(entry)})" for grade, entry in zip(grades, entries)]
            enum.field(f"private final String {field};")
            enum.blocks.append([f"{name}(String {field}) {{", f"    this.{field} = {field};", "}"])
            self.method(enum, field, f"public String {field}()", [f"return {field};"])
            return [], f"{here.use(enum)}.{grades[entries.index(now)]}.{field}()", False
        if kind == "literal":
            pre, expression = [], q(now)
        else:
            pre, expression = self.construct(behaviour, home, now)
        if home is here:
            return pre, expression, False
        method = f"{stem}{pick.of(f'{tag}/maker', ('Name', 'Scheme', 'Choice'))}"
        self.method(home, method, f"public static String {method}()", [*pre, f"return {expression};"])
        return [], f"{ref}{method}()", False

    def carrier(self, behaviour, now):
        """An object that holds the name, built in ``main`` and handed down."""
        pick, tag = self.pick, behaviour["tag"]
        word = OPS[behaviour["op"]]["word"].title()
        name = f"{word}{pick.of(f'{tag}/carrier', CARRIER_NAMES)}"
        unit = self.unit(self.package("provider"), name)
        field = pick.of(f"{tag}/field", ("algorithm", "scheme", "variant"))
        other = pick.of(f"{tag}/other", ("rounds", "window", "retries"))
        amount = 2 + pick.number(f"{tag}/amount", 7)
        variable = self.fresh(lower(name))
        unit.field(f"private final String {field};")
        unit.field(f"private final int {other};")
        assign = [f"    this.{field} = {field};", f"    this.{other} = {other};", "}"]
        built = behaviour["source"] == "builder"
        access = "private" if built else "public"
        unit.blocks.append([f"{access} {name}(String {field}, int {other}) {{", *assign])
        if built:
            self.method(unit, "builder", "public static Builder builder()", ["return new Builder();"])
        self.method(unit, field, f"public String {field}()", [f"return {field};"])
        self.method(unit, other, f"public int {other}()", [f"return {other};"])
        if built:
            self.declared += ["Builder", "build"]
            unit.blocks.append([
                "public static final class Builder {",
                f"    private String {field};",
                f"    private int {other};",
                "",
                f"    public Builder {field}(String {field}) {{",
                f"        this.{field} = {field};",
                "        return this;",
                "    }",
                "",
                f"    public Builder {other}(int {other}) {{",
                f"        this.{other} = {other};",
                "        return this;",
                "    }",
                "",
                f"    public {name} build() {{",
                f"        return new {name}({field}, {other});",
                "    }",
                "}",
            ])
            made = f"{name}.builder().{field}({self.arg(now)}).{other}({amount}).build()"
        else:
            made = f"new {name}({self.arg(now)}, {amount})"
        self.main.use(unit)
        return unit, variable, field, f"{name} {variable} = {made};"

    # The behaviours themselves.

    def provider(self, tag):
        """A class of shared defaults, where a name can live away from its call."""
        pick = self.pick
        name = f"{self.theme[1]}{pick.of(f'{tag}/provider', PROVIDERS)}"
        unit = self.unit(self.package("provider"), name, doc=[
            f"/** Defaults every part of the {self.theme[1]} tooling agrees on. */",
        ])
        if not unit.blocks:
            unit.blocks.append([f"private {name}() {{", "}"])
            unit.field(f"public static final String REGION = {q(pick.of(f'{tag}/region', REGIONS))};")
            unit.field(f"public static final int TIMEOUT_SECONDS = {15 * (1 + pick.number(f'{tag}/timeout', 6))};")
            self.method(unit, "describe", "public static String describe()", [
                'return REGION + " (" + TIMEOUT_SECONDS + "s)";',
            ])
        return unit

    def lookalike(self):
        """A class of the project's own that answers ``getInstance`` with a checksum."""
        if self.fake is None:
            name = self.pick.of("lookalike", LOOKALIKES)
            unit = self.fake = self.unit(self.package("util"), name)
            unit.needs(UTF8, "java.util.zip.CRC32")
            unit.field("private final String label;")
            unit.blocks.append([f"private {name}(String label) {{", "    this.label = label;", "}"])
            self.method(unit, "getInstance", f"public static {name} getInstance(String label)", [f"return new {name}(label);"])
            self.method(unit, "digest", "public byte[] digest(byte[]... chunks)", [
                "CRC32 crc = new CRC32();",
                "crc.update(label.getBytes(StandardCharsets.UTF_8));",
                "for (byte[] chunk : chunks) {",
                "    crc.update(chunk);",
                "}",
                "long value = crc.getValue();",
                "return new byte[] {(byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value};",
            ])
        return self.fake

    def arguments(self, behaviour):
        """What ``main`` passes for the parameters of one behaviour."""
        op = behaviour["op"]
        if op == "digest":
            return [self.input("data")]
        if op == "mac":
            return [self.input("secret"), self.input("data")]
        if op == "cipher":
            size = KEY_BYTES.get(behaviour["alg"].split("/")[0], 32)
            if self.derived:
                self.main.needs("java.util.Arrays")
                return [f"Arrays.copyOf({self.derived}, {size})", self.input("data")]
            return [self.input(f"key{size}"), self.input("data")]
        if op == "kdf":
            return [self.input("phrase"), self.input("salt")]
        if op == "sign":
            return [self.pair, self.input("data")]
        if op == "agree":
            return [self.pair, self.peer]
        if op == "wrap":
            return [self.pair, self.input("key16")]
        return []

    def record(self, behaviour, now, unit, stack, expression, literal, fake):
        names = ALGORITHMS[behaviour["op"]][now]
        service = OPS[behaviour["op"]]["service"]
        if fake:
            if literal:
                self.lone.append(now)
            return
        if literal:
            self.literals.append(names)
        if behaviour["linked"]:
            self.events.append({
                "ids": names[0], "implied": names[1], "unit": unit, "stack": stack,
                "expression": f"{service}.getInstance({expression})", "flows": not literal,
            })
        elif not literal:
            raise RuntimeError("a call that never runs must name its algorithm")

    def dead_block(self, unit, names):
        """A branch behind a constant that is false, at the top of a live method."""
        dead = self.dead
        unit.field(f"private static final boolean {dead['flag']} = false;")
        return [f"if ({dead['flag']}) {{", *("    " + line for line in self.dead_lines(unit, names)), "}"]

    def dead_lines(self, unit, names):
        dead, spec = self.dead, OPS[self.dead["op"]]
        changed = self.twin and self.kind == "latent"
        now = dead["alt"] if changed and dead["change"] == "retarget" else dead["alg"]
        if changed and dead["change"] == "comment":
            release = 2 + self.pick.number("dead/release", 4)
            return [
                f"// {spec['service']}.getInstance({q(now)}) was retired with the {release}.x agents",
                "return new byte[0];",
            ]
        unit.needs(*spec["imports"])
        self.literals.append(ALGORITHMS[dead["op"]][now])
        return spec["body"](q(now), names, "old", False, now)

    def behaviour(self, behaviour):
        if behaviour["place"] == "strategy":
            return self.strategy(behaviour)
        pick, main, spec, tag = self.pick, self.main, OPS[behaviour["op"]], behaviour["tag"]
        retargeted = self.twin and self.kind == "retarget" and behaviour["primary"]
        now = behaviour["alt"] if retargeted else behaviour["alg"]
        fake = self.twin and self.kind == "lookalike" and behaviour["primary"]
        place, source = behaviour["place"], behaviour["source"]
        if place == "other" and not behaviour["primary"] and self.room() < 2:
            place = "wrapper"
        if source == "literal" and self.twin and self.change == "extract" and behaviour["primary"]:
            behaviour = {**behaviour, "source": "local"}
            source = "local"
        method = behaviour["method"]
        if self.twin and self.change == "rename" and behaviour["primary"]:
            method = behaviour["renamed"]
        site = main if place in ("inline", "wrapper") else self.unit(self.package("site"), behaviour["class"])
        relay = None
        if place == "chain":
            relay = self.unit(self.package("relay"), f"{self.theme[1]}{pick.of(f'{tag}/relay', RELAYS)}")
        origin = "inline" if place == "inline" else behaviour["origin"]
        here = site if origin == "inline" else main
        linked = behaviour["linked"]
        arguments = self.arguments(behaviour)
        passed, before, literal = None, [], False
        if source in CARRIERS:
            carrier, variable, getter, line = self.carrier(behaviour, now)
            self.work.append(line)
            if place == "inline":
                expression = f"{variable}.{getter}()"
            else:
                passed = (carrier.name, lower(carrier.name), variable, carrier)
                expression = f"{lower(carrier.name)}.{getter}()"
        else:
            home = here
            if behaviour["home"] == "other" and source not in ("local", "enum"):
                home = self.provider(tag)
            pre, expression, literal = self.source(behaviour, here, home, now)
            if origin == "inline":
                before = pre
            else:
                if literal:
                    self.lone.append(now)
                    literal = False
                if linked:
                    self.work += pre
                parameter = pick.of(f"{tag}/nameparam", NAME_PARAMS)
                passed = ("String", parameter, expression, None)
                expression = parameter
        names = arguments if place == "inline" else [name for _, name in behaviour["params"]]
        local = self.fresh(behaviour["local"]) if place == "inline" else behaviour["local"]
        if fake:
            la = site.use(self.lookalike())
            lines = before + [f"return {la}.getInstance({expression}).digest({', '.join(names)});"]
        else:
            site.needs(*spec["imports"])
            lines = before + spec["body"](expression, names, local, behaviour["short"], now)
        stack = {main.name, site.name} | ({relay.name} if relay else set())
        self.record(behaviour, now, site, stack, expression, literal, fake)
        result = self.fresh(behaviour["result"])
        show = f'System.out.println({q(behaviour["label"] + " ")} + {spec["show"].format(result)});'
        if spec["ret"] == "KeyPair":
            main.needs(KEYPAIR)
        if place == "inline":
            lines[-1] = f"{spec['ret']} {result} = {lines[-1][len('return '):]}"
            self.work += lines + [show]
            self.after(behaviour, result, None)
            return
        if self.dead and self.dead["style"] == "branch" and behaviour["primary"]:
            lines = self.dead_block(site, names) + lines
        typed = [f"{kind} {name}" for kind, name in behaviour["params"]]
        handed = list(arguments)
        if passed:
            typed.insert(0, f"{passed[0]} {passed[1]}")
            handed.insert(0, passed[2])
            if passed[3]:
                site.use(passed[3])
        static = site is main or behaviour["static"] or place == "chain"
        access = "private static" if site is main else "public static" if static else "public"
        site.needs(GSE)
        if static and site is not main and not any(block[0].startswith("private " + site.name) for block in site.blocks):
            site.blocks.insert(0, [f"private {site.name}() {{", "}"])
        self.method(site, method, f"{access} {spec['ret']} {method}({', '.join(typed)}) throws GeneralSecurityException", lines)
        inner = ([passed[1]] if passed else []) + [name for _, name in behaviour["params"]]
        if place == "wrapper":
            call = f"{method}({', '.join(handed)})"
        elif place == "chain":
            entry = pick.of(f"{tag}/relaymethod", RELAY_METHODS)
            relay.needs(GSE)
            if spec["ret"] == "KeyPair" or any(kind == "KeyPair" for kind, _ in behaviour["params"]):
                relay.needs(KEYPAIR)
            if passed and passed[3]:
                relay.use(passed[3])
            relay.field("private int handled;")
            self.method(relay, entry, f"public {spec['ret']} {entry}({', '.join(typed)}) throws GeneralSecurityException", [
                "handled++;",
                f"return {relay.use(site)}.{method}({', '.join(inner)});",
            ])
            self.method(relay, "handled", "public int handled()", ["return handled;"])
            variable = self.fresh(lower(pick.of(f"{tag}/relay", RELAYS)))
            if linked:
                self.work.append(f"{main.use(relay)} {variable} = new {relay.name}();")
            call = f"{variable}.{entry}({', '.join(handed)})"
        elif static:
            call = f"{main.use(site) if linked else site.name}.{method}({', '.join(handed)})"
        else:
            variable = self.fresh(lower(site.name))
            if linked:
                self.work.append(f"{main.use(site)} {variable} = new {site.name}();")
            call = f"{variable}.{method}({', '.join(handed)})"
        if linked:
            self.work += [f"{spec['ret']} {result} = {call};", show]
        self.after(behaviour, result, call)

    def after(self, behaviour, result, call):
        """What later behaviours take from this one."""
        if behaviour["op"] == "keypair":
            self.pair = result
            if any(other["op"] == "agree" for other in self.behaviours):
                self.peer = self.fresh("peer")
                self.work.append(f"KeyPair {self.peer} = {call};")
        if behaviour["op"] == "kdf" and any(other["op"] == "cipher" for other in self.behaviours):
            self.derived = result

    def strategy(self, behaviour):
        """An interface with two implementations of which ``main`` picks one."""
        pick, main, spec, tag = self.pick, self.main, OPS[behaviour["op"]], behaviour["tag"]
        op, role = behaviour["op"], ROLE[behaviour["op"]]
        fake = self.twin and self.kind == "lookalike"
        method = behaviour["renamed"] if self.twin and self.change == "rename" else behaviour["method"]
        package = self.package("site")
        typed = ", ".join(f"{kind} {name}" for kind, name in behaviour["params"])
        signature = f"{spec['ret']} {method}({typed}) throws GeneralSecurityException"
        contract = self.unit(package, role, f"public interface {role}", [
            "/**", f" * One way to produce the {behaviour['label']} of this application.",
            " * Implementations are chosen once, at start-up.", " */",
        ])
        contract.needs(GSE)
        if "KeyPair" in signature:
            contract.needs(KEYPAIR)
        self.method(contract, method, signature, None)
        first, second = pick.of(f"{tag}/styles", STRATEGY)
        names = [name for _, name in behaviour["params"]]
        units = []
        for prefix, name in ((first, behaviour["alg"]), (second, behaviour["spare"])):
            unit = self.unit(package, prefix + role, f"public final class {prefix + role} implements {role}")
            unit.needs(GSE)
            if "KeyPair" in signature:
                unit.needs(KEYPAIR)
            if fake and prefix == first:
                la = unit.use(self.lookalike())
                lines = [f"return {la}.getInstance({q(name)}).digest({', '.join(names)});"]
                self.lone.append(name)
            else:
                unit.needs(*spec["imports"])
                lines = spec["body"](q(name), names, behaviour["local"], behaviour["short"], name)
                self.literals.append(ALGORITHMS[op][name])
            self.method(unit, method, "public " + signature, lines, ["@Override"])
            units.append((unit, name))
        swapped = self.twin and self.kind == "retarget"
        unit, name = units[1 if swapped else 0]
        if not (fake and not swapped):
            self.events.append({
                "ids": ids(op, name), "implied": ALGORITHMS[op][name][1], "unit": unit,
                "stack": {main.name, unit.name},
                "expression": f"{spec['service']}.getInstance({q(name)})",
            })
        variable = self.fresh(lower(role))
        result = self.fresh(behaviour["result"])
        if spec["ret"] == "KeyPair":
            main.needs(KEYPAIR)
        call = f"{variable}.{method}({', '.join(self.arguments(behaviour))})"
        self.work += [
            f"{main.use(contract)} {variable} = new {main.use(unit)}();",
            f"{spec['ret']} {result} = {call};",
            f'System.out.println({q(behaviour["label"] + " ")} + {spec["show"].format(result)});',
        ]
        self.after(behaviour, result, call)

    def dead_method(self):
        dead, main = self.dead, self.main
        unit = main
        if dead["where"] == "site" and self.lead["place"] in ("other", "chain"):
            unit = self.units[self.lead["class"]]
        names = [name for _, name in dead["params"]]
        typed = ", ".join(f"{kind} {name}" for kind, name in dead["params"])
        lines = self.dead_lines(unit, names)
        unit.needs(GSE)
        access = "private static" if unit is main else "static"
        self.method(unit, dead["method"], f"{access} byte[] {dead['method']}({typed}) throws GeneralSecurityException", lines)

    def decoy(self, decoy):
        pick, main, tag, target = self.pick, self.main, decoy["tag"], decoy["id"]
        kind, spelling = decoy["kind"], decoy["spelling"]
        number = 100 + pick.number(f"{tag}/number", 800)
        if kind == "fake-class" and self.kind != "lookalike" and self.room() < 2:
            kind = "fake-call"
        if kind.startswith("comment"):
            text = pick.of(f"{tag}/text", COMMENTS).format(x=spelling, n=number)
            if kind == "comment-line":
                self.extra.append(f"// {text}")
            elif kind == "comment-doc":
                self.docs.append(text + ".")
            else:
                self.block_doc.append(f"/* {text}. */")
        elif kind == "string-const":
            name = self.distinct(f"{tag}/name", ("IMPORT_NOTE", "LEGACY_NOTICE", "UPGRADE_HINT"))
            text = pick.of(f"{tag}/text", MESSAGES).format(x=spelling)
            main.field(f"private static final String {name} = {q(text)};")
            self.extra.append(f"System.out.println({name});")
        elif kind == "string-table":
            name = self.distinct(f"{tag}/name", ("KNOWN_VECTORS", "REFERENCE_ROWS", "SAMPLE_SUMS"))
            second = OTHER_SUMS[pick.number(f"{tag}/second", len(OTHER_SUMS))]
            rows = [(spelling, self.digits(f"{tag}/a")), (second, self.digits(f"{tag}/b"))]
            main.blocks.append([
                f"private static final String[][] {name} = {{",
                *(f"    {{{q(label)}, {q(digits)}}}," for label, digits in rows),
                "};",
            ])
            self.extra.append(f'System.out.println("reference rows " + {name}.length);')
        elif kind == "string-log":
            text = pick.of(f"{tag}/text", MESSAGES).format(x=spelling)
            self.extra.append(f"System.out.println({q(text + ': ')} + args.length);")
        elif kind == "identifier":
            name = self.fresh(pick.of(f"{tag}/name", IDENTIFIERS[target]))
            label = pick.of(f"{tag}/label", ("lane", "column", "quota", "window"))
            self.extra += [f"int {name} = {number % 90 + 3};", f'System.out.println("{label} " + {name});']
        elif kind == "fake-class":
            la = main.use(self.lookalike())
            name = self.fresh("quick")
            self.extra += [
                f"byte[] {name} = {la}.getInstance({self.arg(spelling)}).digest({self.input('data')});",
                f'System.out.println("quick check " + {name}.length);',
            ]
        elif kind == "fake-method":
            options = [
                STEMS[target] + suffix for suffix in FAKE_SUFFIXES
                if named(STEMS[target] + suffix) == {target}
            ]
            name = pick.of(f"{tag}/name", options)
            self.method(main, name, f"private static String {name}(String text)", [
                "int sum = 7;",
                "for (int i = 0; i < text.length(); i++) {",
                "    sum = sum * 31 + text.charAt(i);",
                "}",
                "return Integer.toHexString(sum);",
            ])
            self.extra.append(f'System.out.println("short id " + {name}({SUBJECT}));')
        else:
            name = self.distinct(f"{tag}/name", QUICK)
            self.method(main, name, f"private static long {name}(String kind, byte[] data)", [
                "long total = kind.length();",
                "for (byte b : data) {",
                "    total = total * 131 + (b & 0xff);",
                "}",
                "return total;",
            ])
            self.extra.append(
                f'System.out.println("bucket " + {name}({self.arg(spelling)}, {self.input("data")}));'
            )

    def digits(self, key):
        """Hexadecimal filler that spells nothing."""
        for attempt in range(64):
            text = hashlib.sha256(f"{self.pick.root}/{key}/{attempt}".encode()).hexdigest()[:32]
            if not named(text):
                return text
        raise RuntimeError("no clean filler")

    # The application around the cryptography.

    def story(self):
        pick, main = self.pick, self.main
        doc, model, (f1, v1), (f2, v2), (f3, v3), predicate, limit = self.theme
        setup, closing = [], []
        if self.room() >= 1:
            unit = self.unit(self.package("model"), model, doc=[f"/** The {model} this application works on. */"])
            unit.field(f"private final String {f1};")
            unit.field(f"private final int {f2};")
            unit.field(f"private final String {f3};")
            unit.blocks.append([
                f"public {model}(String {f1}, int {f2}, String {f3}) {{",
                f"    this.{f1} = {f1};", f"    this.{f2} = {f2};", f"    this.{f3} = {f3};", "}",
            ])
            self.method(unit, f1, f"public String {f1}()", [f"return {f1};"])
            self.method(unit, predicate, f"public boolean {predicate}()", [f"return {f2} > {limit};"])
            joiner = pick.of("joiner", ("/", "#", " | "))
            self.method(unit, "describe", "public String describe()", [
                f"return {f1} + {q(joiner)} + {f3} + {q(joiner)} + {f2};",
            ])
            variable = self.fresh(lower(model))
            setup.append(f"{main.use(unit)} {variable} = new {model}({q(v1)}, {v2}, {q(v3)});")
            subject = f"{variable}.describe()"
            closing.append(f'System.out.println({variable}.{f1}() + ({variable}.{predicate}() ? " flagged" : " ok"));')
        else:
            variable = self.fresh("subject")
            setup.append(f"String {variable} = {q(f'{v1}/{v3}/{v2}')};")
            subject = variable
            closing.append(f'System.out.println("done " + {variable}.length());')
        fillers = pick.some("fillers", ("options", "plan", "store", "checksum", "report"), 2)
        for filler in fillers:
            if self.room() >= 2 or (self.room() >= 1 and len(self.units) < 3):
                more, after = getattr(self, f"filler_{filler}")(model, subject)
                setup += more
                closing = after + closing
        lines = self.work + self.extra
        if any(HEX in line for line in lines):
            if self.room() >= 1 and pick.chance("encoder", 75):
                encoder = self.encoder()
                call = f"{main.use(encoder)}.encode"
            else:
                call = "hex"
                main.needs("java.util.HexFormat")
                self.method(main, "hex", "private static String hex(byte[] bytes)", [
                    "return HexFormat.of().formatHex(bytes);",
                ])
        prepared = []
        for kind in self.need:
            if kind == "data":
                main.needs(UTF8)
                prepared.append(f"byte[] body = {subject}.getBytes(StandardCharsets.UTF_8);")
            elif kind == "secret":
                main.needs(UTF8)
                prepared.append(f"byte[] secret = {q(pick.of('secret', SECRETS))}.getBytes(StandardCharsets.UTF_8);")
            elif kind == "phrase":
                prepared.append(f"char[] passphrase = {q(pick.of('phrase', PHRASES))}.toCharArray();")
            elif kind == "salt":
                main.needs(UTF8)
                prepared.append(f"byte[] salt = {q(pick.of('salt', SALTS))}.getBytes(StandardCharsets.UTF_8);")
            else:
                main.needs("java.util.Arrays")
                prepared.append(f"byte[] {kind} = Arrays.copyOf(secret, {kind[3:]});")
        if self.twin and self.change == "reorder" and len(closing) > 1:
            closing[0], closing[1] = closing[1], closing[0]
        elif self.twin and self.change == "reorder":
            closing.append('System.out.println("finished");')
        body = setup + prepared + lines + closing
        body = [line.replace(HEX, call if HEX in line else "").replace(SUBJECT, subject) for line in body]
        main.doc = ["/**", f" * {doc}", *(f" * {line}" for line in self.docs), " */"]
        main.methods.insert(0, (
            self.block_doc, "public static void main(String[] args) throws Exception", body,
        ))
        self.declared.append("main")

    def encoder(self):
        pick = self.pick
        name = pick.of("encoder/name", ("Hex", "Encoding", "Codec"))
        unit = self.unit(self.package("util"), name)
        unit.blocks.append([f"private {name}() {{", "}"])
        style = pick.of("encoder/style", ("table", "format", "base64"))
        if style == "table":
            unit.field('private static final char[] DIGITS = "0123456789abcdef".toCharArray();')
            body = [
                "StringBuilder out = new StringBuilder(bytes.length * 2);",
                "for (byte b : bytes) {",
                "    out.append(DIGITS[(b >> 4) & 0xf]).append(DIGITS[b & 0xf]);",
                "}",
                "return out.toString();",
            ]
        elif style == "format":
            unit.needs("java.util.HexFormat")
            body = ["return HexFormat.of().formatHex(bytes);"]
        else:
            unit.needs("java.util.Base64")
            body = ["return Base64.getEncoder().withoutPadding().encodeToString(bytes);"]
        self.method(unit, "encode", "public static String encode(byte[] bytes)", body)
        self.method(unit, "shorten", "public static String shorten(String text, int width)", [
            'return text.length() <= width ? text : text.substring(0, width) + "...";',
        ])
        return unit

    def filler_options(self, model, subject):
        name = f"{model}Options"
        unit = self.unit(self.package("provider"), name)
        unit.needs("java.util.LinkedHashMap", "java.util.Map")
        unit.field("private final Map<String, String> values = new LinkedHashMap<>();")
        unit.blocks.append([
            f"public {name}(String line) {{",
            '    for (String part : line.split(";")) {',
            "        int cut = part.indexOf('=');",
            "        if (cut > 0) {",
            "            values.put(part.substring(0, cut).trim(), part.substring(cut + 1).trim());",
            "        }",
            "    }",
            "}",
        ])
        self.method(unit, "text", "public String text(String key, String fallback)", [
            "return values.getOrDefault(key, fallback);",
        ])
        self.method(unit, "number", "public int number(String key, int fallback)", [
            "String raw = values.get(key);",
            "return raw == null ? fallback : Integer.parseInt(raw);",
        ])
        variable = self.fresh("options")
        amount = 2 + self.pick.number("options/amount", 5)
        return (
            [f'{self.main.use(unit)} {variable} = new {name}("retries={amount};region=eu;batch=20");'],
            [f'System.out.println("retries " + {variable}.number("retries", 1) + " in " + {variable}.text("region", "local"));'],
        )

    def filler_plan(self, model, subject):
        name = self.pick.of("plan/name", ("RetryPlan", "BackoffPlan", "ChunkPlan"))
        unit = self.unit(self.package("util"), name)
        unit.needs("java.util.ArrayList", "java.util.List")
        unit.field("private final int base;")
        unit.field("private final int ceiling;")
        unit.blocks.append([
            f"public {name}(int base, int ceiling) {{", "    this.base = base;", "    this.ceiling = ceiling;", "}",
        ])
        self.method(unit, "steps", "public List<Integer> steps(int count)", [
            "List<Integer> out = new ArrayList<>();",
            "int next = base;",
            "for (int i = 0; i < count; i++) {",
            "    out.add(Math.min(next, ceiling));",
            "    next *= 2;",
            "}",
            "return out;",
        ])
        variable = self.fresh("plan")
        base = 50 * (1 + self.pick.number("plan/base", 4))
        return (
            [f"{self.main.use(unit)} {variable} = new {name}({base}, 1600);"],
            [f'System.out.println("steps " + {variable}.steps(4));'],
        )

    def filler_store(self, model, subject):
        name = f"{model}Store"
        unit = self.unit(self.package("model"), name)
        unit.needs("java.util.LinkedHashMap", "java.util.Map")
        unit.field("private final Map<String, String> entries = new LinkedHashMap<>();")
        unit.field("private final int capacity;")
        unit.field("private int evictions;")
        unit.blocks.append([f"public {name}(int capacity) {{", "    this.capacity = capacity;", "}"])
        self.method(unit, "put", "public void put(String key, String entry)", [
            "if (entries.size() >= capacity) {",
            "    String oldest = entries.keySet().iterator().next();",
            "    entries.remove(oldest);",
            "    evictions++;",
            "}",
            "entries.put(key, entry);",
        ])
        self.method(unit, "size", "public int size()", ["return entries.size();"])
        self.method(unit, "evictions", "public int evictions()", ["return evictions;"])
        variable = self.fresh("store")
        return (
            [
                f"{self.main.use(unit)} {variable} = new {name}(2);",
                f'{variable}.put("first", {subject});',
                f'{variable}.put("second", {subject} + "#2");',
                f'{variable}.put("third", {subject} + "#3");',
            ],
            [f'System.out.println("kept " + {variable}.size() + ", evicted " + {variable}.evictions());'],
        )

    def filler_checksum(self, model, subject):
        name = self.pick.of("checksum/name", ("Buckets", "Shards", "Partitions"))
        unit = self.unit(self.package("util"), name)
        unit.needs("java.util.zip.CRC32", UTF8)
        unit.blocks.append([f"private {name}() {{", "}"])
        self.method(unit, "of", "public static long of(String text)", [
            "CRC32 crc = new CRC32();",
            "crc.update(text.getBytes(StandardCharsets.UTF_8));",
            "return crc.getValue();",
        ])
        self.method(unit, "bucket", "public static String bucket(String text, int buckets)", [
            'return "b" + (of(text) % buckets);',
        ])
        return [], [f'System.out.println("bucket " + {self.main.use(unit)}.bucket({subject}, 16));']

    def filler_report(self, model, subject):
        name = f"{model}Report"
        unit = self.unit(self.package("model"), name)
        unit.needs("java.util.ArrayList", "java.util.List")
        unit.field("private final List<String> lines = new ArrayList<>();")
        self.method(unit, "add", "public void add(String label, int amount)", [
            'lines.add(label + ": " + amount);',
        ])
        self.method(unit, "render", "public String render()", ['return String.join(", ", lines);'])
        variable = self.fresh("report")
        return (
            [f"{self.main.use(unit)} {variable} = new {name}();", f'{variable}.add("length", {subject}.length());'],
            [f'{variable}.add("arguments", args.length);', f"System.out.println({variable}.render());"],
        )

    # The statement of intent.

    def intent(self, files):
        uses, implied_uses = set(), set()
        for event in self.events:
            uses |= event["ids"]
            implied_uses |= event["implied"]
        present, implied_present = set(uses), set(implied_uses)
        for found, implied in self.literals:
            present |= found
            implied_present |= implied
        scans = {path: scan(text) for path, text in files.items()}
        possible = set()
        if any(event.get("flows") for event in self.events):
            # A whole name the JCA accepts, held in a string, may be one a flowing call could be given.
            held = {text for _, strings, _ in scans.values() for text in strings}
            for table in (*ALGORITHMS.values(), ACCEPTED):
                for name in held & table.keys():
                    possible |= table[name][0]
        unknown = {
            "present": sorted((implied_present | possible) - present),
            "uses": sorted(implied_uses - uses),
        }
        in_file = {path: spelled(strings + words) for path, (_, strings, words) in scans.items()}
        in_project = set().union(*in_file.values())
        evidence = {}
        for event in self.events:
            _, strings, words = scan(event["expression"])
            here = spelled(strings + words)
            place = "direct"
            if event["unit"] is not self.main:
                place = "chain" if len(event["stack"]) >= 3 else "cross-file"
            for algorithm in event["ids"]:
                level = None
                if algorithm not in here:
                    level = "flow"
                    if algorithm not in in_file[event["unit"].path]:
                        level = "flow-cross-file"
                        if algorithm not in in_project:
                            level = "constructed"
                evidence.setdefault(algorithm, []).append((place, level))
        comments = spelled(text for found, _, _ in scans.values() for text in found)
        strings = spelled(text for _, found, _ in scans.values() for text in found)
        words = spelled(text for _, _, found in scans.values() for text in found)
        declared = spelled(self.declared)
        passed = [named(text) for text in self.lone]
        stray = (comments | strings | words) & set(VOCABULARY)
        stray -= self.reserved | {decoy["id"] for decoy in self.decoys}
        if stray:
            raise RuntimeError(f"unplanned spelling of {sorted(stray)} in {self.name}")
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
                        ("identifier", algorithm in words),
                        ("fake-api", algorithm in declared or {algorithm} in passed),
                    )
                    if holds
                ]
                if held:
                    traits[algorithm] = sorted(held)
        return {
            "group": "jca" if self.literals or self.events else "none",
            "form": apps.form(traits),
            "present": sorted(present),
            "uses": sorted(uses),
            "unknown": unknown,
            "traits": traits,
        }

    def run(self):
        self.design()
        for behaviour in self.behaviours:
            self.behaviour(behaviour)
        if self.dead and self.dead["style"] == "method":
            self.dead_method()
        for decoy in self.decoys:
            self.decoy(decoy)
        self.story()
        files = {unit.path: unit.render() for unit in self.units.values()}
        return {path: text.encode() for path, text in files.items()}, self.intent(files)


def combos(seed):
    """Every pairing of a change and a shape, in an order the seed fixes."""
    every = [(kind, shape) for kind in KINDS for shape in SHAPES]
    return sorted(
        every,
        key=lambda combo: hashlib.sha256(f"{ID}/{seed}/order/{combo}".encode()).hexdigest(),
    )


def build(seed, count=None):
    total = suite.PROJECTS if count is None else count
    order = combos(seed)
    names = [apps.project_name(ID, seed, index) for index in range(total)]
    built = {}
    for index, name in enumerate(names):
        pair, twin = divmod(index, 2)
        builder = Builder(seed, pair, twin, names[2 * pair: 2 * pair + 2], order[pair % len(order)])
        files, intent = builder.run()
        built[name] = (files, {**intent, "pair": pair, "index": index})
    return built
