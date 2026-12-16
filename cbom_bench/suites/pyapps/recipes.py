"""The cryptographic operations the Python generator can render.

A variant is one operation with one algorithm choice. ``body`` names every
algorithm where it is called. ``byname`` takes the name from an expression and
``ref`` takes the constructor from one, for the families that allow it. The
ids ``fixed`` are spelled by the call itself. The ids ``var`` are the ones the
name or the constructor decides.
"""

from ... import apps

PARTS = {
    "md5": ("md", 5), "sha1": ("sha", 1), "sha224": ("sha", 224), "sha256": ("sha", 256),
    "sha384": ("sha", 384), "sha512": ("sha", 512), "sha3_256": ("sha3_", 256),
    "blake2b": ("blake", "2b"),
}
SCRYPT = ("pbkdf2", "hmac", "sha256")
RANDOM = "from Crypto.Random import get_random_bytes"
PYCA = "cryptography.hazmat.primitives"


class Variant:
    def __init__(self, family, key, library, imports, body, fixed=(), var=(), **more):
        self.family, self.key, self.library = family, key, library
        self.imports, self.body = list(imports), list(body)
        self.fixed, self.var = tuple(fixed), tuple(var)
        self.implied = tuple(more.pop("implied", ()))
        self.byname = more.pop("byname", None)  # (imports, lines with {name})
        self.ref = more.pop("ref", None)  # (imports, lines with {ref})
        self.ref_literal = more.pop("ref_literal", None)  # (imports, expression)
        self.alias = more.pop("alias", None)  # (module, attribute) to import under another name
        self.attr = more.pop("attr", None)  # (imports, namespace, attribute) for getattr
        self.name = more.pop("name", None)  # the string a by-name call takes
        self.bound = tuple(more.pop("bound", ()))  # ids its import statements bind
        assert not more, more

    @property
    def ids(self):
        return self.fixed + self.var


def _hashlib(name):
    return Variant(
        "hashlib", name, "hashlib", ["import hashlib"],
        [f"return hashlib.{name}(data).hexdigest()"], var=(name,),
        byname=(["import hashlib"], ["return hashlib.new({name}, data).hexdigest()"]),
        ref=([], ["return {ref}(data).hexdigest()"]),
        ref_literal=(["import hashlib"], f"hashlib.{name}"),
        alias=("hashlib", name), attr=(["import hashlib"], "hashlib", name), name=name,
    )


def _hmac(name):
    key = "key = secrets.token_bytes(32)"
    return Variant(
        "hmac", name, "hashlib+hmac", ["import hashlib", "import hmac", "import secrets"],
        [key, f"return hmac.new(key, data, hashlib.{name}).hexdigest()"],
        fixed=("hmac",), var=(name,),
        byname=(["import hmac", "import secrets"], [key, "return hmac.new(key, data, {name}).hexdigest()"]),
        ref=(["import hmac", "import secrets"], [key, "return hmac.new(key, data, {ref}).hexdigest()"]),
        ref_literal=(["import hashlib"], f"hashlib.{name}"), name=name, bound=("hmac",),
    )


def _pbkdf2(name):
    salt = "salt = secrets.token_bytes(16)"
    return Variant(
        "pbkdf2", name, "hashlib", ["import hashlib", "import secrets"],
        [salt, f'return hashlib.pbkdf2_hmac("{name}", data, salt, 1000).hex()'],
        fixed=("pbkdf2",), var=(name,), implied=("hmac",),
        byname=(["import hashlib", "import secrets"], [salt, "return hashlib.pbkdf2_hmac({name}, data, salt, 1000).hex()"]),
        name=name,
    )


def _pyca_hash(name, value):
    imports = [f"from {PYCA} import hashes"]
    tail = ["state.update(data)", "return state.finalize().hex()"]
    return Variant(
        "pyca-hash", name, "cryptography", imports,
        [f"state = hashes.Hash(hashes.{name}())", *tail], var=(value,),
        ref=(imports, ["state = hashes.Hash({ref}())", *tail]),
        ref_literal=(imports, f"hashes.{name}"),
        alias=(f"{PYCA}.hashes", name), attr=(imports, "hashes", name),
    )


def _pyca_hmac(name, value):
    imports = ["import secrets", f"from {PYCA} import hashes, hmac"]
    head, tail = "key = secrets.token_bytes(32)", ["state.update(data)", "return state.finalize().hex()"]
    return Variant(
        "pyca-hmac", name, "cryptography", imports,
        [head, f"state = hmac.HMAC(key, hashes.{name}())", *tail], fixed=("hmac",), var=(value,),
        ref=(["import secrets", f"from {PYCA} import hmac"], [head, "state = hmac.HMAC(key, {ref}())", *tail]),
        ref_literal=([f"from {PYCA} import hashes"], f"hashes.{name}"),
    )


def _pyca_cipher(algorithm, mode, ids):
    size = 8 if algorithm == "TripleDES" else 16
    lines = [f"key = secrets.token_bytes({24 if algorithm == 'TripleDES' else 32})"]
    if algorithm == "ChaCha20":
        lines += ["nonce = secrets.token_bytes(16)", "cipher = Cipher(algorithms.ChaCha20(key, nonce), mode=None)"]
    elif algorithm == "ARC4":
        lines += ["cipher = Cipher(algorithms.ARC4(key), mode=None)"]
    elif mode == "ECB":
        lines += [f"cipher = Cipher(algorithms.{algorithm}(key), modes.ECB())"]
    else:
        length = 12 if mode == "GCM" else size
        lines += [
            f"iv = secrets.token_bytes({length})",
            f"cipher = Cipher(algorithms.{algorithm}(key), modes.{mode}(iv))",
        ]
    lines += [
        f"block = data + bytes(-len(data) % {size})",
        "encryptor = cipher.encryptor()",
        "return encryptor.update(block) + encryptor.finalize()",
    ]
    return Variant(
        "pyca-cipher", f"{algorithm}-{mode}", "cryptography",
        ["import secrets", f"from {PYCA}.ciphers import Cipher, algorithms, modes"], lines, var=ids,
    )


def _pyca_sign(kind, name, value):
    hashes = f"from {PYCA} import hashes"
    if kind == "rsa":
        imports = [hashes, f"from {PYCA}.asymmetric import padding, rsa"]
        body = [
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
            f"return key.sign(data, padding.PKCS1v15(), hashes.{name}())",
        ]
    elif kind == "dsa":
        imports = [hashes, f"from {PYCA}.asymmetric import dsa"]
        body = ["key = dsa.generate_private_key(key_size=1024)", f"return key.sign(data, hashes.{name}())"]
    else:
        imports = [hashes, f"from {PYCA}.asymmetric import ec"]
        body = [
            "key = ec.generate_private_key(ec.SECP256R1())",
            f"return key.sign(data, ec.ECDSA(hashes.{name}()))",
        ]
    return Variant(f"pyca-{kind}", name, "cryptography", imports, body, fixed=(kind,), var=(value,))


def _pyca_kdf(kind, name, value):
    imports = ["import secrets", f"from {PYCA} import hashes"]
    if kind == "pbkdf2":
        imports.append(f"from {PYCA}.kdf.pbkdf2 import PBKDF2HMAC")
        body = [
            "salt = secrets.token_bytes(16)",
            f"kdf = PBKDF2HMAC(algorithm=hashes.{name}(), length=32, salt=salt, iterations=1000)",
        ]
        fixed, implied = ("pbkdf2",), ("hmac",)
    else:
        imports = imports[1:] + [f"from {PYCA}.kdf.hkdf import HKDF"]
        body = [f'kdf = HKDF(algorithm=hashes.{name}(), length=32, salt=None, info=b"session")']
        fixed, implied = ("hkdf",), ("hmac",)
    return Variant(
        f"pyca-{kind}", name, "cryptography", imports, [*body, "return kdf.derive(data)"],
        fixed=fixed, var=(value,), implied=implied, bound=fixed if kind == "pbkdf2" else fixed,
    )


def _dome_cipher(module, mode, ids):
    key = {"AES": 32, "DES": 8, "DES3": 24, "ARC4": 16, "ChaCha20": 32}[module]
    size = 16 if module == "AES" else 8
    lines = [f"key = get_random_bytes({key})"]
    data = "data"
    if module == "ARC4":
        lines.append("cipher = ARC4.new(key)")
    elif module == "ChaCha20":
        lines += ["nonce = get_random_bytes(12)", "cipher = ChaCha20.new(key=key, nonce=nonce)"]
    elif mode == "GCM":
        lines += ["nonce = get_random_bytes(12)", "cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)"]
    elif mode == "CTR":
        lines += ["nonce = get_random_bytes(8)", f"cipher = {module}.new(key, {module}.MODE_CTR, nonce=nonce)"]
    else:
        data = "block"
        lines.append(f"block = data + bytes(-len(data) % {size})")
        if mode == "CBC":
            lines += [f"iv = get_random_bytes({size})", f"cipher = {module}.new(key, {module}.MODE_CBC, iv)"]
        else:
            lines.append(f"cipher = {module}.new(key, {module}.MODE_ECB)")
    return Variant(
        "dome-cipher", f"{module}-{mode}", "pycryptodome",
        [f"from Crypto.Cipher import {module}", RANDOM], [*lines, f"return cipher.encrypt({data})"],
        var=ids, bound=ids[:1],
    )


def _all():
    found = [_hashlib(name) for name in PARTS]
    found += [_hmac(name) for name in ("md5", "sha1", "sha256", "sha384", "sha512")]
    found += [_pbkdf2(name) for name in ("sha1", "sha256", "sha512")]
    found.append(Variant(
        "scrypt", "scrypt", "hashlib", ["import hashlib", "import secrets"],
        ["salt = secrets.token_bytes(16)", "return hashlib.scrypt(data, salt=salt, n=16, r=8, p=1).hex()"],
        fixed=("scrypt",), implied=SCRYPT,
    ))
    hashes = {
        "MD5": "md5", "SHA1": "sha1", "SHA224": "sha224", "SHA256": "sha256",
        "SHA384": "sha384", "SHA512": "sha512", "SHA3_256": "sha3_256",
    }
    found += [_pyca_hash(name, value) for name, value in hashes.items()]
    found += [_pyca_hmac(name, hashes[name]) for name in ("SHA1", "SHA256", "SHA512")]
    found += [
        _pyca_cipher("AES", "CBC", ("aes", "cbc")), _pyca_cipher("AES", "CTR", ("aes", "ctr")),
        _pyca_cipher("AES", "GCM", ("aes", "gcm")), _pyca_cipher("AES", "ECB", ("aes", "ecb")),
        _pyca_cipher("TripleDES", "CBC", ("tdes", "cbc")), _pyca_cipher("TripleDES", "ECB", ("tdes", "ecb")),
        _pyca_cipher("ChaCha20", "none", ("chacha20",)), _pyca_cipher("ARC4", "none", ("rc4",)),
    ]
    aead = f"from {PYCA}.ciphers.aead import "
    for name, ids in (("AESGCM", ("aes", "gcm")), ("ChaCha20Poly1305", ("chacha20",))):
        found.append(Variant(
            "pyca-aead", name, "cryptography", ["import secrets", aead + name],
            [
                f"key = {name}.generate_key({'bit_length=256' if name == 'AESGCM' else ''})",
                "nonce = secrets.token_bytes(12)",
                f"return {name}(key).encrypt(nonce, data, None)",
            ],
            var=ids, bound=ids,
        ))
    found += [_pyca_sign("rsa", name, hashes[name]) for name in ("SHA256", "SHA384", "SHA1")]
    found += [_pyca_sign("ec", name, hashes[name]) for name in ("SHA256", "SHA384")]
    found += [_pyca_sign("dsa", name, hashes[name]) for name in ("SHA256", "SHA1")]
    found.append(Variant(
        "pyca-curve", "ed25519", "cryptography",
        [f"from {PYCA}.asymmetric.ed25519 import Ed25519PrivateKey"],
        ["key = Ed25519PrivateKey.generate()", "return key.sign(data)"],
        var=("ed25519",), implied=("sha512",),
    ))
    found.append(Variant(
        "pyca-curve", "x25519", "cryptography",
        [f"from {PYCA}.asymmetric.x25519 import X25519PrivateKey"],
        [
            "key = X25519PrivateKey.generate()",
            "peer = X25519PrivateKey.generate()",
            "return key.exchange(peer.public_key())",
        ],
        var=("x25519",),
    ))
    found += [_pyca_kdf("pbkdf2", name, hashes[name]) for name in ("SHA256", "SHA512")]
    found += [_pyca_kdf("hkdf", name, hashes[name]) for name in ("SHA256", "SHA384")]
    found.append(Variant(
        "pyca-scrypt", "scrypt", "cryptography", ["import secrets", f"from {PYCA}.kdf.scrypt import Scrypt"],
        ["salt = secrets.token_bytes(16)", "kdf = Scrypt(salt=salt, length=32, n=2**4, r=8, p=1)", "return kdf.derive(data)"],
        fixed=("scrypt",), implied=SCRYPT, bound=("scrypt",),
    ))
    for name in ("MD5", "SHA1", "SHA256", "SHA384", "SHA512", "SHA3_256"):
        found.append(Variant(
            "dome-hash", name, "pycryptodome", [f"from Crypto.Hash import {name}"],
            [f"return {name}.new(data).hexdigest()"], var=(hashes[name],), bound=(hashes[name],),
        ))
    for name in ("SHA1", "SHA256", "SHA512"):
        found.append(Variant(
            "dome-hmac", name, "pycryptodome", [f"from Crypto.Hash import HMAC, {name}", RANDOM],
            ["key = get_random_bytes(32)", f"return HMAC.new(key, data, digestmod={name}).hexdigest()"],
            fixed=("hmac",), var=(hashes[name],), bound=("hmac", hashes[name]),
        ))
    found += [
        _dome_cipher("AES", "GCM", ("aes", "gcm")), _dome_cipher("AES", "CBC", ("aes", "cbc")),
        _dome_cipher("AES", "CTR", ("aes", "ctr")), _dome_cipher("AES", "ECB", ("aes", "ecb")),
        _dome_cipher("DES", "ECB", ("des", "ecb")), _dome_cipher("DES", "CBC", ("des", "cbc")),
        _dome_cipher("DES3", "CBC", ("tdes", "cbc")), _dome_cipher("ARC4", "none", ("rc4",)),
        _dome_cipher("ChaCha20", "none", ("chacha20",)),
    ]
    for name in ("SHA256", "SHA512"):
        found.append(Variant(
            "dome-pbkdf2", name, "pycryptodome",
            [f"from Crypto.Hash import {name}", "from Crypto.Protocol.KDF import PBKDF2", RANDOM],
            ["salt = get_random_bytes(16)", f"return PBKDF2(data, salt, 32, count=1000, hmac_hash_module={name})"],
            fixed=("pbkdf2",), var=(hashes[name],), implied=("hmac",), bound=("pbkdf2", hashes[name]),
        ))
    for module, call, ids in (
        ("RSA", "RSA.generate(2048)", ("rsa",)),
        ("DSA", "DSA.generate(2048)", ("dsa",)),
        ("ECC", 'ECC.generate(curve="P-256")', ("ec",)),
    ):
        found.append(Variant(
            "dome-key", module, "pycryptodome", [f"from Crypto.PublicKey import {module}"],
            [f"key = {call}", "return key.public_key().export_key()"], var=ids, bound=ids,
        ))
    return found


VARIANTS = _all()
for _variant in VARIANTS:
    # A variant's code spells its own ids and nothing else in the vocabulary.
    _spelled = apps.named(" ".join(_variant.body)) & set(apps.VOCABULARY)
    assert set(_variant.ids) <= _spelled <= set(_variant.ids) | set(_variant.implied), (_variant.family, _variant.key, _spelled)
    assert not set(_variant.implied) & set(_variant.ids)
FAMILIES = {}
for _variant in VARIANTS:
    FAMILIES.setdefault(_variant.family, []).append(_variant)
