"""Local scanner execution, input paths and file-linked CycloneDX claims."""

import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cbom_bench import apps
from cbom_bench.vocabulary import identify

LANGUAGES = {".py": "python", ".java": "java", ".js": "javascript"}


def language(extensions):
    """The one language a suite's files are written in."""
    found = {LANGUAGES.get(extension) for extension in extensions}
    if len(found) != 1 or None in found:
        raise ValueError(f"unsupported file types {', '.join(extensions) or 'none'}")
    return found.pop()


def claimed(roles):
    """The role a tool's listing stands for: presence in a project suite."""
    return "present" if "present" in roles else "uses"


def spelled(name, vocabulary):
    """The in-scope ids that a tool's own name for an algorithm spells."""
    return apps.named(name) & set(vocabulary)


def count(value, name="jobs", most=64):
    """A ``--set`` option that must be a small positive whole number."""
    text = str(value)
    if not re.fullmatch(r"[1-9]\d?", text) or int(text) > most:
        raise ValueError(f"{name} must be a whole number from 1 to {most}")
    return int(text)


def pool(jobs, function, items):
    """One tool invocation per item, at most ``jobs`` at once. Any failure stops the run."""
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = [executor.submit(function, item) for item in items]
        try:
            return [future.result() for future in futures]
        except BaseException:
            for future in futures:
                future.cancel()
            raise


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


def run(output, command, env, cwd=None, timeout=300):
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
                timeout=timeout,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
    finally:
        (output / "seconds").write_text(str(time.monotonic() - start))
    return (output / "run.log").read_text()


def check(log):
    if not isinstance(log, str) or re.search(
        # A Java class name such as IllegalStateException or OutOfMemoryError counts.
        r"\b(\w*errors?|fail(?:ed|ure|ures)?|skip(?:ped|ping|s)?|timeouts?|"
        r"timed out|\w*exception|aborted|partial)\b",
        log,
        re.IGNORECASE,
    ):
        raise ValueError("incomplete scanner log")


def assets(bom, names, directory, vocabulary, role="uses", whole=False):
    """Algorithm assets of a CycloneDX document as claims on the files they cite.

    The asset's ``name`` is the only field read for an algorithm. For the role
    ``uses`` it must be one hash, and a family or an unknown hash stops the
    run. For ``present`` every in-scope id the name spells counts, so
    ``AES-128-GCM`` lists aes and gcm. An asset must cite a file through
    ``evidence.occurrences``. With ``whole`` an asset that cites none is a
    listing for everything scanned and counts for every file in ``names``.
    """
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
        if role == "present":
            ids = spelled(component["name"], vocabulary)
        else:
            variant = identify(component["name"], vocabulary)
            ids = {variant} if variant else set()
        occurrences = component.get("evidence", {}).get("occurrences", [])
        if not isinstance(occurrences, list):
            raise ValueError("project-level algorithm without file evidence")
        if not occurrences:
            if not whole:
                raise ValueError("project-level algorithm without file evidence")
            for name in found:
                found[name].update(ids)
        for occurrence in occurrences:
            found[file_name(occurrence["location"], found, directory)].update(ids)
    return {name: {role: sorted(ids)} for name, ids in found.items()}
