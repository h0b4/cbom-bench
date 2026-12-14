"""Hoba scan through its public CLI and ``findings.json``.

Options
  executable  path to the ``hoba`` command (required)
  clef_url    classifier endpoint, default http://localhost:30000
  thorough    "true" to have the classifier read every line

Caching is always off so that every attempt is a fresh execution. A failed
chunk, a skipped file or a SHA-2 finding without a variant stops the run.
"""

import subprocess

from cbom_bench.adapters import read_json
from cbom_bench.assets import HASH_IDS
from cbom_bench.vocabulary import FAMILIES, identify

from ._local import file_name, inputs

NAME = "hoba"
CLAIMS = (
    "Each confirmed occurrence naming an in-scope hash is one usage claim for "
    "its file. Hoba's output has no separate role for a name in text."
)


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


def rows(result, vocabulary=HASH_IDS, *, names=None, directory="sources"):
    """Project confirmed, variant-specific occurrences onto file usage."""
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
    for item in result["occurrences"]:
        name = file_name(item["file"], found, directory)
        variants = []
        if item["tag"] == "sha2":
            variants = [(item.get("detail") or {}).get("algorithm")]
        found[name].update(algorithms(item["tag"], variants, vocabulary))
    return {name: {"uses": sorted(values)} for name, values in found.items()}


def command(executable, clef_url="http://localhost:30000", thorough="false"):
    if thorough not in ("true", "false"):
        raise ValueError("thorough must be true or false")
    extra = ["--thorough"] if thorough == "true" else []
    return [str(executable), "scan", "--no-cache", "--clef-url", clef_url, *extra, "-f", "json"]


def identity(executable, **options):
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout.strip()
    settings = {"command": " ".join(command("hoba", **options)[1:])}
    return {"name": NAME, "version": version, "settings": settings}


def reported(output):
    """Settings the tool itself wrote, for the attempt record."""
    result = read_json(output / "findings.json")
    return {key: result.get(key) for key in ("tool_version", "criteria", "config")}


def adapter(output, executable, vocabulary=HASH_IDS, **options):
    def invoke(directory):
        names = inputs(directory)
        subprocess.run(
            [*command(executable, **options), "-o", str(output), str(directory)],
            check=True,
            timeout=3600,
        )
        return rows(
            read_json(output / "findings.json"), vocabulary, names=names, directory=directory
        )

    return invoke
