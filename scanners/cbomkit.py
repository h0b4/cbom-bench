"""CBOMkit through the local Java action.

Options
  tools  directory containing jdk21 and cbomkit/{cbomkit-action,slf4j-simple.jar}

Require matching Python index, scanned file and inventory totals. The log
does not identify individual files without findings. For a collection of
project directories, run the action separately on each project.
"""

import re
from pathlib import Path
from zipfile import ZipFile

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json

from ._local import assets, check, inputs, run

NAME = "cbomkit"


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
            "separate_project_roots": True,
        },
    }


def adapter(output, *, tools, vocabulary=HASH_IDS):
    output = output.resolve()
    root = Path(tools).resolve()
    action = root / "cbomkit/cbomkit-action"

    def project(directory, destination):
        names = inputs(directory)
        home = destination / "home"
        log = run(
            destination,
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
                "GITHUB_OUTPUT": str(destination / "gh_output"),
                "CBOMKIT_OUTPUT_DIR": str(destination / "cbom"),
                "CBOMKIT_JAVA_REQUIRE_BUILD": "false",
                "CBOMKIT_EXCLUDE": "zzz_never_matches_zzz",
                "CBOMKIT_GENERATE_MODULE_CBOMS": "false",
                "CBOMKIT_JAVA_JAR_DIR": str(action / "java/scan"),
            },
        )
        return rows(
            parse_json((destination / "cbom/cbom.json").read_text()),
            log,
            names,
            directory,
            vocabulary=vocabulary,
        )

    def invoke(directory):
        # The action indexes only one sibling project when pointed at a
        # collection. Keep all files of each project together for analysis.
        roots = sorted(directory.iterdir())
        if any(path.is_file() for path in roots):
            return project(directory, output)
        found = {}
        for root in roots:
            results = project(root, output / root.name)
            found.update({f"{root.name}/{name}": row for name, row in results.items()})
        return found

    return invoke


CLAIMS = "File-linked CycloneDX algorithm occurrences count after matching indexed and scanned file totals, since CBOMkit gives no per-file completion list."


def rows(bom, log, names, directory="sources", *, vocabulary=HASH_IDS):
    check(log)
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
        return assets({**bom, "components": components}, names, directory, vocabulary)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed CBOMkit output") from exc
