"""Local scanner execution, input paths and file-linked CycloneDX claims."""

import json
import re
import subprocess
import time
from pathlib import Path

from cbom_bench.vocabulary import identify


def inputs(directory):
    return sorted(
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file()
    )


def file_name(path, names, directory):
    """Accept a source-relative, source-prefixed or absolute input path only."""
    if not isinstance(path, str) or ".." in Path(path).parts:
        raise ValueError(f"unmapped file {path!r}")
    reported = Path(path)
    root = Path(directory)
    candidates = {reported.as_posix()}
    for prefix in (root, Path(root.name)):
        if reported.is_relative_to(prefix):
            candidates.add(reported.relative_to(prefix).as_posix())
    matches = {candidate for candidate in candidates if candidate in names}
    if len(matches) != 1:
        raise ValueError(f"unmapped file {path!r}")
    return matches.pop()


def run(output, command, env, cwd=None):
    """Shared local runner for the three external scanners."""
    output.mkdir(parents=True, exist_ok=True)
    home = output / "home"
    home.mkdir()
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(home),
        "XDG_CACHE_HOME": str(home),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    environment.update(env)
    (output / "command.json").write_text(json.dumps(list(map(str, command))))
    start = time.monotonic()
    try:
        with (output / "run.log").open("w") as log:
            subprocess.run(
                command,
                cwd=cwd or output,
                env=environment,
                check=True,
                timeout=300,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
    finally:
        (output / "seconds").write_text(str(time.monotonic() - start))
    return (output / "run.log").read_text()


def check(log):
    if not isinstance(log, str) or re.search(
        r"\b(errors?|fail(?:ed|ure|ures)?|skip(?:ped|ping|s)?|timeouts?|"
        r"timed out|exception|aborted|partial)\b",
        log,
        re.IGNORECASE,
    ):
        raise ValueError("incomplete scanner log")


def assets(bom, names, directory, vocabulary):
    found = {name: set() for name in names}
    if bom["bomFormat"] != "CycloneDX" or not isinstance(bom["components"], list):
        raise ValueError("invalid CycloneDX document")
    for component in bom["components"]:
        if component.get("components"):
            raise ValueError("unsupported nested components")
        if component["type"] != "cryptographic-asset":
            continue
        if component["cryptoProperties"]["assetType"] != "algorithm":
            continue
        variant = identify(component["name"], vocabulary)
        occurrences = component.get("evidence", {}).get("occurrences", [])
        if not isinstance(occurrences, list) or not occurrences:
            raise ValueError("project-level algorithm without file evidence")
        for occurrence in occurrences:
            name = file_name(occurrence["location"], found, directory)
            if variant:
                found[name].add(variant)
    return {name: {"uses": sorted(ids)} for name, ids in found.items()}
