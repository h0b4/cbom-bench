"""Map scanner spellings to submission IDs independently of the v1 asset profile."""

import re

# CycloneDX Cryptography Registry names. Truncated SHA-512 is a distinct hash.
NAMES = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha512_224": "SHA-512/224",
    "sha512_256": "SHA-512/256",
}
SHA = {key for key in NAMES if key.startswith("sha")}
FAMILIES = {"sha": SHA, "sha2": SHA - {"sha1"}, "md": {"md5"}}


def _compact(name):
    return re.sub(r"[-_ ]", "", name.lower())


SPELLINGS = {_compact(name): key for key, name in NAMES.items()}
SPELLINGS.update({_compact(key): key for key in NAMES})


def identify(name, vocabulary):
    """Scope specific hashes, rejecting ambiguous or unknown in-scope names."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"unrecognised algorithm {name!r}")
    compact = _compact(name)
    if compact in SPELLINGS:
        key = SPELLINGS[compact]
        return key if key in vocabulary else None
    if compact in FAMILIES:
        if FAMILIES[compact].intersection(vocabulary):
            raise ValueError(f"unresolved algorithm {name!r}")
        return None
    # These other families are distinct from SHA-1, SHA-2 and MD5.
    if re.fullmatch(r"sha3(?:224|256|384|512)?|shake(?:128|256)?|md[24]", compact):
        return None
    if (compact.startswith("sha") and SHA.intersection(vocabulary)) or (
        compact.startswith("md") and "md5" in vocabulary
    ):
        raise ValueError(f"unrecognised algorithm {name!r}")
    return None
