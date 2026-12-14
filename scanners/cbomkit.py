"""tools=directory containing jdk21 and cbomkit/{cbomkit-action,slf4j-simple.jar}.

Require a clean exit, Python module index count and final scanned total
equal to the detached file count, plus the reported inventory size.
The log does not identify individual files without findings.
"""

import json
import re
import subprocess
import time
from pathlib import Path
from zipfile import ZipFile

NAME = "cbomkit"


def _run(output, command, env, cwd=None):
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


def identity(*, tools):
    jar = Path(tools) / "cbomkit/cbomkit-action/CBOMkit-action.jar"
    with ZipFile(jar) as archive:
        props = archive.read("META-INF/maven/org.pqca/CBOMkit-action/pom.properties")
    version = re.search(r"^version=(.+)$", props.decode(), re.MULTILINE)[1].strip()
    return {
        "name": NAME,
        "version": version,
        "settings": {
            "build": False,
            "modules": False,
            "exclude": "zzz_never_matches_zzz",
            "jdk": 21,
            "heap": "8g",
        },
    }


def adapter(output, *, tools):
    output = output.resolve()
    root = Path(tools).resolve()
    action = root / "cbomkit/cbomkit-action"

    def invoke(directory):
        home = output / "home"
        log = _run(
            output,
            [
                root / "jdk21/bin/java",
                "-Xmx8g",
                f"-Duser.home={home}",
                f"-Djava.io.tmpdir={home}",
                "-Dorg.slf4j.simpleLogger.defaultLogLevel=info",
                "-cp",
                f"{action}/CBOMkit-action.jar:{root}/cbomkit/slf4j-simple.jar",
                "org.pqca.Main",
            ],
            {
                "GITHUB_WORKSPACE": str(directory),
                "GITHUB_OUTPUT": str(output / "gh_output"),
                "CBOMKIT_OUTPUT_DIR": str(output / "cbom"),
                "CBOMKIT_JAVA_REQUIRE_BUILD": "false",
                "CBOMKIT_EXCLUDE": "zzz_never_matches_zzz",
                "CBOMKIT_GENERATE_MODULE_CBOMS": "false",
                "CBOMKIT_JAVA_JAR_DIR": str(action / "java/scan"),
            },
        )
        return rows(
            json.loads((output / "cbom/cbom.json").read_text()),
            log,
            [p.name for p in directory.iterdir()],
            directory,
        )

    return invoke


CLAIMS = "File-linked CycloneDX algorithm occurrences count after matching indexed and scanned file totals, since CBOMkit gives no per-file completion list."


def _file(path, names, directory):
    if not isinstance(path, str) or ".." in Path(path).parts:
        raise ValueError(f"unmapped file {path!r}")
    p = Path(path)
    if p.name in names and (
        p.parent == Path(".")
        or p.parent == Path(directory)
        or p.parent == Path(Path(directory).name)
    ):
        return p.name
    raise ValueError(f"unmapped file {path!r}")


def _variant(name):
    if not isinstance(name, str) or not name.strip():
        raise ValueError("invalid algorithm name")
    compact = re.sub(r"[-_ ]", "", name.lower())
    if compact in {"sha2", "sha"}:
        raise ValueError(f"unresolved algorithm {name}")
    if compact in {"sha256", "sha384", "sha512"}:
        return compact
    return None


def _check(log):
    if not isinstance(log, str) or re.search(
        r"\b(errors?|fail(?:ed|ure|ures)?|skip(?:ped|ping|s)?|timeouts?|timed out|exception|aborted|partial)\b",
        log,
        re.IGNORECASE,
    ):
        raise ValueError("incomplete scanner log")


def _assets(bom, names, directory):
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
        variant = _variant(component["name"])
        occurrences = component.get("evidence", {}).get("occurrences", [])
        if not isinstance(occurrences, list) or not occurrences:
            raise ValueError("project-level algorithm without file evidence")
        for occurrence in occurrences:
            name = _file(occurrence["location"], found, directory)
            if variant:
                found[name].add(variant)
    return {name: {"uses": sorted(ids)} for name, ids in found.items()}


def rows(bom, log, names, directory="sources"):
    _check(log)
    try:
        # CBOMkit omits the components key for a zero-finding inventory.
        components = bom.get("components", [])
        if (
            re.findall(r"\[(\d+) \.py files\]", log) != [str(len(names))]
            or "Scanned 1 python projects" not in log
            or re.findall(r"Scanned (\d+) files with", log) != [str(len(names))]
            or re.findall(r"Wrote cbom .* with (\d+) findings", log)
            != [str(len(components))]
        ):
            raise ValueError("incomplete CBOMkit scan")
        return _assets({**bom, "components": components}, names, directory)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed CBOMkit output") from exc
