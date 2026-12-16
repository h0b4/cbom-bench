"""The closed set of library calls the Python verifier understands.

An *operation* invokes its ids when called, together with the ids of every
descriptor among its arguments. A *descriptor* names an algorithm and invokes
nothing. ``implied`` lists primitives a construction contains without naming
them. A by-name operation reads an algorithm name from one argument.
"""

HASHES = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b")
NAMES = {name: name for name in HASHES}
SCRYPT = ("pbkdf2", "hmac", "sha256")


class Spec:
    """One entry of the table. ``kind`` is ns, op, desc, const, plain or value."""

    def __init__(self, kind, ids=(), **more):
        self.kind, self.ids = kind, tuple(ids)
        self.members = more.pop("members", {})
        self.name = more.pop("name", None)  # (position, keyword) of a by-name argument
        self.required = more.pop("required", False)
        self.need = more.pop("need", None)  # a keyword the call must pass
        self.implied = tuple(more.pop("implied", ()))
        self.key = more.pop("key", False)
        self.value = more.pop("value", None)
        self.path = ""
        assert not more, more


def ns(members=None, ids=()):
    return Spec("ns", ids, members=dict(members or {}))


def op(*ids, **more):
    return Spec("op", ids, **more)


def desc(*ids):
    return Spec("desc", ids)


def const(*ids):
    return Spec("const", ids)


PLAIN = Spec("plain")  # callable, returns an opaque value, invokes nothing
OPAQUE = Spec("opaque")  # a namespace whose every member is opaque


def keyclass(*ids, implied=()):
    make = op(*ids, key=True, implied=implied)
    return ns({"generate": make, "from_private_bytes": make})


def pycryptodome_cipher(name, modes=("ecb", "cbc", "ctr", "gcm")):
    members = {"new": op(name), "block_size": Spec("value", value=16), "key_size": Spec("value", value=16)}
    members.update({f"MODE_{mode.upper()}": const(mode) for mode in modes})
    return ns(members, ids=(name,))


_PYCA = "cryptography.hazmat.primitives"
_PYCA_HASHES = {
    "MD5": "md5", "SHA1": "sha1", "SHA224": "sha224", "SHA256": "sha256",
    "SHA384": "sha384", "SHA512": "sha512", "SHA3_256": "sha3_256", "BLAKE2b": "blake2b",
}
_DOME_HASHES = {**_PYCA_HASHES, "SHA1": "sha1"}

TABLE = {
    "hashlib": ns({
        **{name: op(name) for name in HASHES},
        "new": op(name=(0, "name"), required=True),
        "pbkdf2_hmac": op("pbkdf2", implied=("hmac",), name=(0, "hash_name"), required=True),
        "scrypt": op("scrypt", implied=SCRYPT),
    }),
    "hmac": ns({
        "new": op("hmac", name=(2, "digestmod"), required=True),
        "digest": op("hmac", name=(2, "digest"), required=True),
        "compare_digest": PLAIN,
    }),
    "cryptography.fernet": ns({"Fernet": op(implied=("aes", "cbc", "hmac", "sha256"))}),
    "cryptography.hazmat.backends": ns({"default_backend": PLAIN}),
    f"{_PYCA}.serialization": OPAQUE,
    f"{_PYCA}.padding": OPAQUE,
    f"{_PYCA}.hashes": ns({"Hash": op(), **{k: desc(v) for k, v in _PYCA_HASHES.items()}}),
    f"{_PYCA}.hmac": ns({"HMAC": op("hmac")}),
    f"{_PYCA}.ciphers": ns({"Cipher": op()}),
    f"{_PYCA}.ciphers.algorithms": ns({
        "AES": desc("aes"), "TripleDES": desc("tdes"),
        "ChaCha20": desc("chacha20"), "ARC4": desc("rc4"),
    }),
    f"{_PYCA}.ciphers.modes": ns({
        "ECB": desc("ecb"), "CBC": desc("cbc"), "CTR": desc("ctr"), "GCM": desc("gcm"),
    }),
    f"{_PYCA}.ciphers.aead": ns({
        "AESGCM": op("aes", "gcm"), "ChaCha20Poly1305": op("chacha20"),
    }),
    f"{_PYCA}.asymmetric.rsa": ns({"generate_private_key": op("rsa", key=True)}),
    f"{_PYCA}.asymmetric.dsa": ns({"generate_private_key": op("dsa", key=True)}),
    f"{_PYCA}.asymmetric.ec": ns({
        "generate_private_key": op("ec", key=True),
        "SECP256R1": desc(), "SECP384R1": desc(), "ECDSA": desc("ec"), "ECDH": desc("ec"),
    }),
    f"{_PYCA}.asymmetric.padding": ns({
        "PKCS1v15": desc(), "PSS": desc(), "OAEP": desc(), "MGF1": desc(),
    }),
    f"{_PYCA}.asymmetric.ed25519": ns({"Ed25519PrivateKey": keyclass("ed25519", implied=("sha512",))}),
    f"{_PYCA}.asymmetric.x25519": ns({"X25519PrivateKey": keyclass("x25519")}),
    f"{_PYCA}.kdf.pbkdf2": ns({"PBKDF2HMAC": op("pbkdf2", implied=("hmac",), need="algorithm")}),
    f"{_PYCA}.kdf.scrypt": ns({"Scrypt": op("scrypt", implied=SCRYPT)}),
    f"{_PYCA}.kdf.hkdf": ns({"HKDF": op("hkdf", implied=("hmac",), need="algorithm")}),
    "Crypto.Random": ns({"get_random_bytes": PLAIN}),
    "Crypto.Hash.HMAC": ns({"new": op("hmac", need="digestmod")}, ids=("hmac",)),
    **{
        f"Crypto.Hash.{name}": ns({"new": op(value)}, ids=(value,))
        for name, value in _DOME_HASHES.items()
    },
    "Crypto.Cipher.AES": pycryptodome_cipher("aes"),
    "Crypto.Cipher.DES": pycryptodome_cipher("des", ("ecb", "cbc", "ctr")),
    "Crypto.Cipher.DES3": pycryptodome_cipher("tdes", ("ecb", "cbc", "ctr")),
    "Crypto.Cipher.ARC4": ns({"new": op("rc4")}, ids=("rc4",)),
    "Crypto.Cipher.ChaCha20": ns({"new": op("chacha20")}, ids=("chacha20",)),
    "Crypto.Cipher.ChaCha20_Poly1305": ns({"new": op("chacha20")}, ids=("chacha20",)),
    "Crypto.PublicKey.RSA": ns({"generate": op("rsa", key=True)}, ids=("rsa",)),
    "Crypto.PublicKey.DSA": ns({"generate": op("dsa", key=True)}, ids=("dsa",)),
    "Crypto.PublicKey.ECC": ns({"generate": op("ec", key=True)}, ids=("ec",)),
    "Crypto.Protocol.KDF": ns({
        "PBKDF2": op("pbkdf2", implied=("hmac",), need="hmac_hash_module"),
        "scrypt": op("scrypt", implied=SCRYPT),
        "HKDF": op("hkdf", implied=("hmac",)),
    }),
}
# The library a dotted path belongs to, for a project's ``group``.
LIBRARIES = {"hashlib": "hashlib", "hmac": "hmac", "cryptography": "cryptography", "Crypto": "pycryptodome"}


def _link():
    """Create the packages above every listed module and name every entry."""
    for path in sorted(TABLE):
        parts = path.split(".")
        for cut in range(1, len(parts)):
            parent = TABLE.setdefault(".".join(parts[:cut]), ns())
            parent.members.setdefault(parts[cut], TABLE[".".join(parts[: cut + 1])] if ".".join(parts[: cut + 1]) in TABLE else ns())
            TABLE.setdefault(".".join(parts[: cut + 1]), parent.members[parts[cut]])

    def name(spec, path):
        if spec.path or spec in (PLAIN, OPAQUE):
            return
        spec.path = path
        for key, member in spec.members.items():
            name(member, f"{path}.{key}")

    for path in sorted(TABLE):
        name(TABLE[path], path)


_link()
