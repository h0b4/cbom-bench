"""Run a scanner against a detached source tree and bind completed rows to bytes."""

import hashlib
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ROLES, USAGE
from .assets import HASH_IDS, normalize_hash


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate JSON key")
    return dict(items)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def scan(sources, adapter, suite=USAGE):
    """adapter(path) returns one role dictionary per completed file, or raises."""
    if suite not in (USAGE, ROLES):
        raise ValueError("unknown suite")
    with TemporaryDirectory() as temp:
        directory = Path(temp) / "sources"
        directory.mkdir()
        digests = {}
        for file in sources.iterdir():
            if file.is_symlink() or not file.is_file() or file.suffix != ".py":
                raise ValueError(f"unexpected input {file.name}")
            data = file.read_bytes()
            (directory / file.name).write_bytes(data)
            digests[file.name] = hashlib.sha256(data).hexdigest()

        rows = adapter(directory)
        if not digests or not isinstance(rows, dict) or rows.keys() != digests.keys():
            raise ValueError("adapter must confirm every file")
        roles = {"uses", "mentions"} if suite == ROLES else {"uses"}
        files = {}
        for name, row in rows.items():
            if not isinstance(row, dict) or row.keys() != roles:
                raise ValueError(f"incomplete adapter result for {name}")
            for values in row.values():
                if (
                    not isinstance(values, list)
                    or len(values) != len(set(values))
                    or any(value not in HASH_IDS for value in values)
                ):
                    raise ValueError(f"invalid claims for {name}")
            path = directory / name
            if (
                path.is_symlink()
                or hashlib.sha256(path.read_bytes()).hexdigest() != digests[name]
            ):
                raise ValueError(f"scanner changed {name}")
            files[name] = {"sha256": digests[name], **row}
        return {"suite": suite, "files": files} if suite == ROLES else files


def hoba_rows(result):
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
    if len(found) != len(result["files"]) or not isinstance(
        result["occurrences"], list
    ):
        raise ValueError("invalid Hoba file or occurrence list")
    for item in result["occurrences"]:
        claims = found[item["file"]]
        if item["tag"] == "sha2":
            variant = item["detail"].get("algorithm")
            if not variant:
                raise ValueError(f"unresolved SHA-2 variant in {item['file']}")
            # Known out-of-scope SHA-2 variants do not count in v1.
            if variant in ("SHA-224", "SHA-512/224", "SHA-512/256"):
                continue
            claims.add(normalize_hash(variant).identifier)
    return {name: {"uses": sorted(values)} for name, values in found.items()}


def hoba(executable, output):
    """Return a local-only CLI adapter. Retain the scanner's public JSON for audit."""

    def invoke(directory):
        subprocess.run(
            [
                str(executable),
                "scan",
                str(directory),
                "--no-cache",
                "--clef-url",
                "http://localhost:30000",
                "-f",
                "json",
                "-o",
                str(output),
            ],
            check=True,
        )
        return hoba_rows(read_json(output / "findings.json"))

    return invoke
