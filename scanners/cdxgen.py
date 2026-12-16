"""cdxgen through the local cbom command.

Options
  tools  directory containing node, jdk25 and cdxgen/node_modules with native Atom
  jobs   invocations at once in a project suite, 1 to 64, default 1

The command runs with ``-t python``, ``-t java`` or ``-t js`` after the
suite's language. It completes on all three. On this version it lists
algorithms for Python code that uses the ``cryptography`` package and nothing
for the Java and JavaScript constructs tried, which is a completed scan with
no findings and not a refusal.

Require successful Atom subprocesses, a reachables array, validated BOM
and an object slice for each source. Module slices establish file coverage
even without calls. They do not prove every crypto flow was resolved.
Only algorithm assets count, never dependency names or call spellings.
Block registry metadata requests, unrelated to source analysis.

The claim is read from the ``name`` of a CycloneDX component whose asset type
is ``algorithm``. cdxgen lists such an asset for whatever it was pointed at
and cites no file. In a file suite that cannot be placed and stops the run.
In a project suite each project is scanned on its own, ``jobs`` at a time,
and an asset without a file is recorded on every file of that project, which
the benchmark folds into the project's one row. One invocation over the
whole tree would list the same assets with no project to put them in.
"""

import json
import re
import shlex
from pathlib import Path

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json

from ._local import assets, check, claimed, count, file_name, inputs, language, pool, run

NAME = "cdxgen"
TYPES = {"python": "python", "java": "java", "javascript": "js"}


def identity(*, tools, jobs="1"):
    package = Path(tools) / "cdxgen/node_modules/@cdxgen/cdxgen/package.json"
    return {
        "name": NAME,
        "version": json.loads(package.read_text())["version"],
        "settings": {
            "command": "cbom",
            "type": TYPES,
            "install_deps": False,
            "ast_cache": False,
            "heap": "3g",
            "jdk": 25,
            "formulation": False,
            "pypi": False,
            "separate_project_roots": "project suites",
            "jobs": count(jobs),
        },
    }


def adapter(
    output, *, tools, jobs="1", vocabulary=HASH_IDS, roles=("uses",), extensions=(".py",)
):
    output = output.resolve()
    root = Path(tools).resolve()
    modules = root / "cdxgen/node_modules"
    jobs = count(jobs)
    kind = TYPES[language(extensions)]
    projects = claimed(roles) == "present"

    def scan(directory, output):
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
        bom = output / f"{kind}.json"
        log = run(
            output,
            [
                modules / ".bin/cbom",
                "-t",
                kind,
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
            timeout=900,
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
            usages=parse_json((output / f"{kind}-usages.slices.json").read_text()),
            reachables=parse_json((output / f"{kind}-reachables.slices.json").read_text()),
            roles=roles,
            whole=projects,
        )

    def invoke(directory):
        if not projects:
            return scan(directory, output)
        roots = sorted(directory.iterdir())
        if any(path.is_file() for path in roots):
            raise ValueError("expected one directory for each project")
        found = {}
        scanned = pool(jobs, lambda root: scan(root, output / root.name), roots)
        for root, results in zip(roots, scanned):
            found.update({f"{root.name}/{name}": row for name, row in results.items()})
        return found

    return invoke


CLAIMS = (
    "Each CycloneDX algorithm asset is one claim: of usage in a file suite, where it "
    "must cite its file and name one hash, and of presence in a project suite, where "
    "every in-scope algorithm its name spells counts for the project scanned. Assets "
    "count after BOM validation and Atom usage coverage, which confirms indexing but "
    "cannot prove per-file cryptographic analysis."
)


def rows(
    bom, log, names, directory="sources", *, usages, reachables, vocabulary=HASH_IDS,
    roles=("uses",), whole=False,
):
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
        return assets(bom, names, directory, vocabulary, claimed(roles), whole)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed cdxgen output") from exc
