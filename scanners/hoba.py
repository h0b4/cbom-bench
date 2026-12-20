"""Hoba scan through its public CLI and ``findings.json``.

Options
  executable   path to the ``hoba`` command (required)
  clef_url     classifier endpoint, default http://localhost:30000
  thorough     "true" to have the classifier read every line
  vendored     "true" to pass ``--include-vendored``. Without it Hoba skips
               ``third_party/``, ``vendor/`` and the like, and a suite that keeps
               sources there stops the run, since those files are not in the report
  concurrency  requests in flight, 1 to 64. Hoba's own default when not given
  model        model id to ask for. Hoba's own default when not given
  key_env      name of the environment variable that holds an API key, for an
               endpoint that wants one. Hoba cannot send a key, so the adapter
               opens a forwarder on this machine that adds it (``_forward``)
               and points Hoba there. The sources then leave this machine for
               ``clef_url``, which Hoba itself would only do with its
               ``--allow-remote`` switch: set this for sources that may go
  price_per_mtok  what the endpoint charges for a million input tokens, in
               dollars. The record then carries the cost of the run

Caching is always off so that every attempt is a fresh execution. One
invocation reads the whole tree, since Hoba classifies each file on its own.
A failed chunk, a skipped file or a file missing from the report stops the run.

What is read from an occurrence
  ``tag``               the algorithm, or a family of algorithms
  ``detail.algorithm``  the member of a family
  ``detail.hash``       the hash a construction is built on  (project suites)
  ``detail.mode``       the block mode of a cipher            (project suites)
No other field is read. Not the snippet, the confidence or the key size.

Tags that are one algorithm: md5, sha1, hmac, aes, rc4, chacha20, ecb, cbc,
ctr, gcm, rsa, dsa, pbkdf2, scrypt and hkdf, and ecc, which is ``ec`` for
ECDSA, ECDH and any named curve alike.

Tags that are a family, resolved only by ``detail.algorithm``
  sha2        SHA-224, SHA-256, SHA-384 or SHA-512
  sha3        SHA3-256. Other SHA-3 sizes and SHAKE are outside the vocabulary
  blake2      BLAKE2b. BLAKE2s is outside the vocabulary
  des         DES or 3DES
  curve25519  Ed25519 or X25519. The tag alone cannot tell them apart

A family occurrence whose detail names no member cannot be resolved to one
algorithm. In a project suite it is left out. In a file suite an unresolved
SHA-2 stops the run, as it always has. Every other tag (blowfish, dh, pqc,
bcrypt, argon2, tls, jwt, x509, csprng, weak_prng, hardcoded_key, static_iv,
custom_crypto, tls_verify_disabled, weak_key_size) names nothing in scope.
"""

import json
import os
import subprocess

from cbom_bench import apps
from cbom_bench.adapters import read_json
from cbom_bench.assets import HASH_IDS
from cbom_bench.vocabulary import FAMILIES, identify

from ._forward import Forwarder
from ._local import claimed, count, file_name, inputs

NAME = "hoba"
ENDPOINT = "endpoint.json"
CLAIMS = (
    "Each confirmed occurrence that names an in-scope algorithm is one claim for its "
    "file: of usage in a file suite, of presence in a project suite. The tag names the "
    "algorithm. For the family tags sha2, sha3, blake2, des and curve25519 the "
    "occurrence's detail must name the member, and in a project suite an occurrence "
    "that does not is left out. There a detail's hash and mode count too. Hoba's "
    "output has no separate role for a name in text."
)

EXACT = {
    **{tag: tag for tag in (
        "md5", "sha1", "hmac", "aes", "rc4", "chacha20", "ecb", "cbc", "ctr", "gcm",
        "rsa", "dsa", "pbkdf2", "scrypt", "hkdf",
    )},
    "ecc": "ec",
}
MEMBERS = {
    "sha2": {"sha224", "sha256", "sha384", "sha512"},
    "sha3": {"sha3_256"},
    "blake2": {"blake2b"},
    "des": {"des", "tdes"},
    "curve25519": {"ed25519", "x25519"},
}
HASHES = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b"}
MODES = {"ecb", "cbc", "ctr", "gcm"}


def algorithms(tag, variants, vocabulary):
    """MD5 and SHA-1 have their own tags. SHA-2 requires variant evidence."""
    if tag != "sha2":
        algorithm = identify(tag, vocabulary)
        return {algorithm} if algorithm else set()
    if not FAMILIES["sha2"].intersection(vocabulary):
        return set()
    if not isinstance(variants, list) or not variants or not all(variants):
        raise ValueError("unresolved SHA-2 variant")
    found = set()
    for variant in variants:
        algorithm = identify(variant, FAMILIES["sha2"])
        if not algorithm:
            raise ValueError(f"unrecognised SHA-2 variant {variant!r}")
        if algorithm in vocabulary:
            found.add(algorithm)
    return found


def _spelled(values):
    if not isinstance(values, list):
        raise ValueError(f"invalid Hoba detail {values!r}")
    return set().union(*(apps.named(value) for value in values if value is not None))


def present(tag, members, qualifiers, vocabulary):
    """The ids one finding lists in a project suite.

    ``members`` are the names that may pick a member of the tag's family.
    ``qualifiers`` are the names that may add the hash or the block mode the
    finding gives for a construction. A tag outside the table lists nothing.
    """
    if tag in EXACT:
        found = {EXACT[tag]}
    elif tag in MEMBERS:
        found = _spelled(members) & MEMBERS[tag]
    else:
        return set()
    found |= _spelled(qualifiers) & (HASHES | MODES)
    return found & set(vocabulary)


def listed(item, vocabulary, project):
    """One occurrence of ``findings.json`` as ids."""
    detail = item.get("detail") or {}
    if not isinstance(detail, dict):
        raise ValueError(f"invalid Hoba detail {detail!r}")
    if not project:
        variants = [detail.get("algorithm")] if item["tag"] == "sha2" else []
        return algorithms(item["tag"], variants, vocabulary)
    return present(
        item["tag"],
        [detail.get("algorithm")],
        [detail.get("hash"), detail.get("mode")],
        vocabulary,
    )


def rows(result, vocabulary=HASH_IDS, *, names=None, directory="sources", roles=("uses",)):
    """Project confirmed, variant-specific occurrences onto their files."""
    stats = result["stats"]
    if (
        result["tool"] != "hoba-sec"
        or stats["chunks_failed"] != 0
        or stats["files_skipped"]
        or stats["files_scanned"] != len(result["files"])
        or any(c["skipped"] or c.get("error") for c in result.get("chunks", []))
        # Every chunk the totals count must be listed, so none can hide an error.
        or stats.get("chunks", 0) != len(result.get("chunks", []))
    ):
        raise ValueError("incomplete Hoba scan")
    if names is None:
        names = [item["file"] for item in result["files"]]
    found = {file_name(item["file"], names, directory): set() for item in result["files"]}
    if (
        len(found) != len(result["files"])
        or set(found) != set(names)
        or not isinstance(result["occurrences"], list)
    ):
        raise ValueError("invalid Hoba file or occurrence list")
    role = claimed(roles)
    for item in result["occurrences"]:
        name = file_name(item["file"], found, directory)
        found[name].update(listed(item, vocabulary, role == "present"))
    return {name: {role: sorted(values)} for name, values in found.items()}


def command(executable, clef_url="http://localhost:30000", thorough="false", concurrency=None, model=None,
            key_env=None, price_per_mtok=None, vendored="false"):
    if thorough not in ("true", "false") or vendored not in ("true", "false"):
        raise ValueError("thorough and vendored must be true or false")
    extra = ["--thorough"] if thorough == "true" else []
    extra += ["--include-vendored"] if vendored == "true" else []
    if concurrency is not None:
        extra += ["--concurrency", str(count(concurrency, "concurrency"))]
    if model is not None:
        extra += ["--model", str(model)]
    price(price_per_mtok)
    return [str(executable), "scan", "--no-cache", "--clef-url", clef_url, *extra, "-f", "json"]


def price(text):
    if text is None:
        return None
    try:
        value = float(text)
    except (TypeError, ValueError):
        value = -1.0
    if not 0 <= value < 1e6:
        raise ValueError("price_per_mtok must be a number of dollars")
    return value


def identity(executable, **options):
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout.strip()
    settings = {"command": " ".join(command("hoba", **options)[1:])}
    if options.get("key_env"):
        # The name of the variable, never its value.
        settings["key_from"] = options["key_env"]
        settings["forwarded"] = True
    if options.get("price_per_mtok") is not None:
        settings["price_per_mtok"] = price(options["price_per_mtok"])
    return {"name": NAME, "version": version, "settings": settings}


def reported(output):
    """Settings the tool itself wrote, for the attempt record."""
    result = read_json(output / "findings.json")
    stats = result.get("stats") or {}
    told = {
        **{key: result.get(key) for key in ("tool_version", "criteria", "config")},
        # What the classifier was asked, for the cost of a run. It answers with
        # scores, so there are no output tokens to count.
        **{key: stats[key] for key in ("requests", "input_tokens", "cached_tokens", "retries") if key in stats},
        **({"seconds": round(stats["wall_s"], 1)} if "wall_s" in stats else {}),
    }
    file = output / ENDPOINT
    if file.is_file():
        endpoint = read_json(file)
        told["endpoint"] = {key: endpoint[key] for key in ("url", "forwarded", "answered_by", "requests", "failed", "retried") if key in endpoint}
        rate, tokens = endpoint.get("price_per_mtok"), endpoint.get("input_tokens", told.get("input_tokens"))
        if rate is not None and tokens is not None:
            # The endpoint's own count when it was forwarded, the tool's otherwise.
            told["cost_usd"] = round(tokens * rate / 1e6, 6)
    return told


def adapter(output, executable, vocabulary=HASH_IDS, roles=("uses",), **options):
    def scan(directory, url):
        subprocess.run(
            [*command(executable, **{**options, "clef_url": url}), "-o", str(output), str(directory)],
            check=True,
            timeout=6 * 3600,
        )

    def invoke(directory):
        names = inputs(directory)
        url = options.get("clef_url", "http://localhost:30000")
        endpoint = {"url": url, "forwarded": False, "price_per_mtok": price(options.get("price_per_mtok"))}
        if options.get("key_env"):
            key = os.environ.get(options["key_env"])
            if not key:
                raise ValueError(f"the environment variable {options['key_env']} holds no key")
            with Forwarder(url, key) as door:
                try:
                    scan(directory, door.url)
                finally:
                    endpoint.update(forwarded=True, **door.totals())
                    output.mkdir(parents=True, exist_ok=True)
                    (output / ENDPOINT).write_text(json.dumps(endpoint, indent=2, sort_keys=True) + "\n")
        else:
            # A local classifier answers about one request a second whatever the
            # concurrency, so a suite of several thousand files takes over an hour.
            scan(directory, url)
            if endpoint["price_per_mtok"] is not None:
                (output / ENDPOINT).write_text(json.dumps(endpoint, indent=2, sort_keys=True) + "\n")
        return rows(
            read_json(output / "findings.json"),
            vocabulary,
            names=names,
            directory=directory,
            roles=roles,
        )

    return invoke
