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
from cbom_bench.assets import normalize_hash

NAME = "hoba"
CLAIMS = (
    "Each confirmed SHA-2 occurrence naming SHA-256, SHA-384 or SHA-512 is one usage "
    "claim for its file. Hoba's output has no separate role for a name in text."
)
OUT_OF_SCOPE = ("SHA-224", "SHA-512/224", "SHA-512/256")


def rows(result):
    """Project confirmed, variant-specific SHA-2 occurrences onto file usage."""
    stats = result["stats"]
    if (
        result["tool"] != "hoba-sec"
        or stats["chunks_failed"] != 0
        or stats["files_skipped"]
        or stats["files_scanned"] != len(result["files"])
        or any(c["skipped"] for c in result.get("chunks", []))
    ):
        raise ValueError("incomplete Hoba scan")
    found = {item["file"]: set() for item in result["files"]}
    if len(found) != len(result["files"]) or not isinstance(result["occurrences"], list):
        raise ValueError("invalid Hoba file or occurrence list")
    for item in result["occurrences"]:
        claims = found[item["file"]]
        if item["tag"] == "sha2":
            variant = item["detail"].get("algorithm")
            if not variant:
                raise ValueError(f"unresolved SHA-2 variant in {item['file']}")
            if variant not in OUT_OF_SCOPE:
                claims.add(normalize_hash(variant).identifier)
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


def adapter(output, executable, **options):
    def invoke(directory):
        subprocess.run(
            [*command(executable, **options), "-o", str(output), str(directory)],
            check=True,
            timeout=3600,
        )
        return rows(read_json(output / "findings.json"))

    return invoke
