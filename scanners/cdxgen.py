"""cdxgen through the local cbom command.

Options
  tools  directory containing node, jdk25 and cdxgen/node_modules with native Atom

Require successful Atom subprocesses, a reachables array, validated BOM
and an object slice for each source. Module slices establish file coverage
even without calls. They do not prove every crypto flow was resolved.
Only algorithm occurrences count, never dependency names or call spellings.
Block registry metadata requests, unrelated to source analysis.
"""

import json
import re
import shlex
from pathlib import Path

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json

from ._local import assets, check, file_name, inputs, run

NAME = "cdxgen"


def identity(*, tools):
    package = Path(tools) / "cdxgen/node_modules/@cdxgen/cdxgen/package.json"
    return {
        "name": NAME,
        "version": json.loads(package.read_text())["version"],
        "settings": {
            "command": "cbom",
            "type": "python",
            "install_deps": False,
            "ast_cache": False,
            "heap": "3g",
            "jdk": 25,
            "formulation": False,
            "pypi": False,
        },
    }


def adapter(output, *, tools, vocabulary=HASH_IDS):
    output = output.resolve()
    root = Path(tools).resolve()
    modules = root / "cdxgen/node_modules"

    def invoke(directory):
        names = inputs(directory)
        output.mkdir(parents=True, exist_ok=True)
        (atom,) = modules.glob("@appthreat/atom-*/bin/atom")
        wrapper = output / "atom.sh"
        wrapper.write_text(
            """#!/bin/sh
added=0
case " $* " in
  *" --no-ast-cache "*) ;;
  *) for arg do
       shift
       set -- "$@" "$arg"
       if [ "$added" = 0 ] && [ "${arg#-}" = "$arg" ]; then
         set -- "$@" --no-ast-cache
         added=1
       fi
     done ;;
esac
"""
            + f'{shlex.quote(str(atom))} -Djava.io.tmpdir="$TMPDIR" "$@"\n'
            + 'status=$?\necho "$status" >> "$ATOM_STATUS"\nexit "$status"\n'
        )
        wrapper.chmod(0o700)
        bom = output / "python.json"
        log = run(
            output,
            [
                modules / ".bin/cbom",
                "-t",
                "python",
                "--no-install-deps",
                "--no-include-formulation",
                "--no-progress",
                "--json-pretty",
                "-o",
                bom,
                directory,
            ],
            {
                "PATH": f"{root}/node/bin:{root}/jdk25/bin:/usr/bin:/bin",
                "JAVA_HOME": str(root / "jdk25"),
                "ATOM_CMD": str(wrapper),
                "ATOM_STATUS": str(output / "atom.status"),
                "ATOM_TOOLS_WORK_DIR": str(output),
                "ATOM_MAX_HEAP": "3g",
                "CDXGEN_NO_PROGRESS": "1",
                "NO_COLOR": "1",
                "CI": "false",
                "PYPI_URL": "file:///nonexistent/",
                "CDXGEN_ALLOWED_HOSTS": "localhost",
                "npm_config_offline": "true",
            },
        )
        statuses = (output / "atom.status").read_text().splitlines()
        if len(statuses) < 2 or any(status != "0" for status in statuses):
            raise ValueError("incomplete Atom subprocesses")
        return rows(
            parse_json(bom.read_text()),
            log,
            names,
            directory,
            vocabulary=vocabulary,
            usages=parse_json((output / "python-usages.slices.json").read_text()),
            reachables=parse_json(
                (output / "python-reachables.slices.json").read_text()
            ),
        )

    return invoke


CLAIMS = "Only file-linked CycloneDX algorithm occurrences count after BOM validation and Atom usage coverage, which confirms indexing but cannot prove per-file cryptographic analysis."


def rows(bom, log, names, directory="sources", *, usages, reachables, vocabulary=HASH_IDS):
    check(log)
    try:
        if (
            "Creating reachables slice for " not in log
            or "Creating usages slice for " not in log
            or not re.search(r"Validating BOM\s+valid\b", log)
            or not isinstance(reachables, list)
            or not isinstance(usages["objectSlices"], list)
        ):
            raise ValueError("incomplete cdxgen analysis")
        scanned = {
            file_name(item["fileName"], names, directory) for item in usages["objectSlices"]
        }
        if scanned != set(names):
            raise ValueError("incomplete Atom file coverage")
        return assets(bom, names, directory, vocabulary)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed cdxgen output") from exc
