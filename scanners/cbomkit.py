"""CBOMkit through the local Java action.

Options
  tools  directory containing jdk21 and cbomkit/{cbomkit-action,slf4j-simple.jar}
  jobs   invocations at once for a collection of projects, 1 to 64, default 1
  timeout  seconds one project may take, default 300. A project that takes
         longer stops the run

CBOMkit analyses Python and Java. It reads no JavaScript, so a JavaScript
suite is refused before anything runs.

One invocation covers one project. Pointed at a collection of project
directories the action indexes a single one of them, so each project is
scanned on its own, ``jobs`` at a time, with its own output directory.

Without a build file the action takes the first innermost directory that
holds sources as the whole project and reads nothing else. Its exclude option
decides which directories it may pick. The pattern set here matches every
path that does not end in the language's suffix, which is every directory and
no source file. The action then falls back to the directory it was given and
reads every source file below it as one module. The pattern also replaces the
action's default list, which would leave out files named like tests.

Require matching indexed, parsed, scanned and occurrence totals for the
suite's language in every invocation, and a log without a warning. The log
does not identify individual files without findings.

The claim is read from the ``name`` of a CycloneDX component whose asset type
is ``algorithm``, on each file its ``evidence.occurrences`` cite. Keys, salts
and other related material are not read.
"""

import re
from pathlib import Path
from zipfile import ZipFile

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json

from ._local import assets, check, claimed, count, inputs, language, pool, run

NAME = "cbomkit"
# What the action calls each language it can index, by file suffix.
INDEXED = {"python": ".py", "java": ".java"}
# Matches a directory and never a source file, so the given root is the module.
# A scan of one small project is mostly JVM start-up. These cut its processor
# time to a third and change nothing it reports.
JVM = ("-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC")
EXCLUDE = {name: rf".(?<!{re.escape(suffix)})$" for name, suffix in INDEXED.items()}
UNCHANGED = "The Java analyzer cannot skip unchanged files in this context."


def seconds(value):
    if not re.fullmatch(r"[1-9]\d{0,4}", str(value)):
        raise ValueError("timeout must be a whole number of seconds from 1 to 99999")
    return int(str(value))


def identity(*, tools, jobs="1", timeout=None):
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
            "exclude": EXCLUDE,
            "jdk": 21,
            "heap": "8g",
            "jvm": " ".join(JVM),
            "separate_project_roots": True,
            "jobs": count(jobs),
            **({"timeout": seconds(timeout)} if timeout is not None else {}),
        },
    }


def adapter(
    output, *, tools, jobs="1", vocabulary=HASH_IDS, roles=("uses",), extensions=(".py",), timeout=None
):
    limit = seconds(timeout) if timeout is not None else None  # the runner's own limit when not given
    output = output.resolve()
    root = Path(tools).resolve()
    action = root / "cbomkit/cbomkit-action"
    jobs = count(jobs)
    role = claimed(roles)
    written = language(extensions)
    if written not in INDEXED:
        raise ValueError(f"{NAME} does not analyse {written}")

    def project(directory, destination):
        names = inputs(directory)
        home = destination / "home"
        log = run(
            destination,
            [
                root / "jdk21/bin/java",
                "-Xmx8g",
                *JVM,
                f"-Duser.home={home}",
                f"-Djava.io.tmpdir={home}",
                "-Dorg.slf4j.simpleLogger.defaultLogLevel=info",
                "-cp",
                f"{action}/CBOMkit-action.jar:{root}/cbomkit/slf4j-simple.jar",
                "org.pqca.Main",
            ],
            {
                "GITHUB_WORKSPACE": str(directory),
                "GITHUB_OUTPUT": str(destination / "gh_output"),
                "CBOMKIT_OUTPUT_DIR": str(destination / "cbom"),
                "CBOMKIT_JAVA_REQUIRE_BUILD": "false",
                "CBOMKIT_EXCLUDE": EXCLUDE[written],
                "CBOMKIT_GENERATE_MODULE_CBOMS": "false",
                "CBOMKIT_JAVA_JAR_DIR": str(action / "java/scan"),
            },
            **({"timeout": limit} if limit else {}),
        )
        return rows(
            parse_json((destination / "cbom/cbom.json").read_text()),
            log,
            names,
            directory,
            vocabulary=vocabulary,
            roles=roles,
            extensions=extensions,
        )

    def invoke(directory):
        # The action indexes only one sibling project when pointed at a
        # collection. Keep all files of each project together for analysis.
        roots = sorted(directory.iterdir())
        if any(path.is_file() for path in roots):
            return project(directory, output)
        found = {}
        scanned = pool(jobs, lambda root: project(root, output / root.name), roots)
        for root, results in zip(roots, scanned):
            found.update({f"{root.name}/{name}": row for name, row in results.items()})
        return found

    return invoke


CLAIMS = (
    "Each file-linked CycloneDX algorithm occurrence is one claim for its file: of usage "
    "in a file suite, where the asset name must be one hash, and of presence in a "
    "project suite, where every in-scope algorithm the asset name spells counts. They "
    "count after matching indexed and scanned file totals, since CBOMkit gives no "
    "per-file completion list."
)


def rows(
    bom, log, names, directory="sources", *, vocabulary=HASH_IDS, roles=("uses",),
    extensions=(".py",),
):
    # The Java analyser says this once in every run. It is not a skipped file.
    check(log.replace(UNCHANGED, ""))
    if re.search(r"^\[[^\]]*\] WARN\b", log, re.MULTILINE):
        raise ValueError("incomplete scanner log")
    written = language(extensions)
    if written not in INDEXED:
        raise ValueError(f"{NAME} does not analyse {written}")
    total = str(len(names))
    try:
        # CBOMkit omits the components key for a zero-finding inventory.
        components = bom.get("components", [])
        claims = assets(
            {**bom, "components": components}, names, directory, vocabulary, claimed(roles)
        )
        # The action counts one finding for each occurrence of each component.
        findings = sum(
            len(component.get("evidence", {}).get("occurrences", []))
            for component in components
        )
        if (
            # One module, holding every file, and no module of another language.
            re.findall(r"\[(\d+) (\S+) files\]", log) != [(total, INDEXED[written])]
            or f"Scanned 1 {written} projects" not in log
            or re.findall(r"Scanned (\d+) files with", log) != [total]
            or re.findall(r"Wrote cbom .* with (\d+) findings", log) != [str(findings)]
            or written == "java"
            and re.findall(r"parse (\d+) Main java source files", log) != [total]
        ):
            raise ValueError("incomplete CBOMkit scan")
        return claims
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed CBOMkit output") from exc
