"""Build source trees and a private statement of intent."""

import hashlib
import json
from inspect import signature
from pathlib import Path

from . import ROLES, SUITES, USAGE, apps, suites
from .assets import HASH_IDS, catalog_ids

FORMS = (
    "direct",
    "alias",
    "wrapper",
    "comment",
    "string",
    "unused",
    "mixed",
    "removed",
)


def render(form, name, other, symbol):
    direct = f'import hashlib\nresult = hashlib.{name}(b"abc").hexdigest()\n'
    decoy = f'# hashlib.{other}(b"abc").hexdigest()\n'
    programs = {
        "direct": direct,
        "alias": f'from hashlib import {name} as {symbol}\nresult = {symbol}(b"abc").hexdigest()\n',
        "wrapper": (
            f"import hashlib as {symbol}\ndef compute(data):\n"
            f'    return {symbol}.{name}(data).hexdigest()\nresult = compute(b"abc")\n'
        ),
        "comment": f'# hashlib.{name}(b"abc").hexdigest()\nresult = None\n',
        "string": f'result = "hashlib.{name}"\n',
        "unused": f"from hashlib import {name} as {symbol}\nresult = None\n",
        "mixed": direct + decoy,
        "removed": "import hashlib\nresult = None\n",
    }
    return programs[form]


def generate(root: Path, seed: int, suite=USAGE, *, cbom=None, limit=None):
    """Write the sources and the manifest. ``limit`` keeps the first projects, in whole twin pairs."""
    if suite not in SUITES:
        raise ValueError("unknown suite")
    names = HASH_IDS if cbom is None else catalog_ids(cbom)
    package = suites.load(suite)
    if limit is not None and (
        getattr(package, "UNIT", "file") != "project" or type(limit) is not int or limit < 2 or limit % 2
    ):
        raise ValueError("a limit is a number of projects in whole twin pairs, for a project suite")
    build = suites.part(suite, "generate").build if package else None
    # A suite that can render a sample alone is not asked for the rest.
    sample = {"limit": limit} if limit and "limit" in signature(build).parameters else {}
    built = build(seed, **sample) if package else {}
    sources = root / "sources"
    root.mkdir(parents=True, exist_ok=False)
    sources.mkdir()
    cases = {}
    if getattr(package, "UNIT", "file") == "project":
        # One case per project directory. Its digest covers every file in it.
        for project, (files, intent) in built.items():
            if limit and min(part["index"] for part in (intent.values() if hasattr(package, "split") else [intent])) >= limit:
                continue
            digests = {}
            for inside, source in files.items():
                file = sources / project / inside
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(source)
                digests[inside] = hashlib.sha256(source).hexdigest()
            if hasattr(package, "split"):
                # A suite that scores parts of a project states the intent of each part.
                parts = package.split({f"{project}/{inside}": value for inside, value in digests.items()})
                for key, held in parts.items():
                    cases[key] = {"sha256": apps.digest(held), "files": held, **intent[key.partition("/")[2]]}
                continue
            cases[project] = {"sha256": apps.digest(digests), "files": digests, **intent}
        built = {}
    for path, (source, intent) in built.items():
        file = sources / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(source)
        cases[path] = {"sha256": hashlib.sha256(source).hexdigest(), **intent}
    for index, name in enumerate(() if suites.load(suite) else names):
        for form in (names if suite == ROLES else FORMS):
            key = hashlib.sha256(f"{seed}/{name}/{form}".encode()).hexdigest()
            path = key[:16] + ".py"
            if suite == ROLES:
                # Group by the fixed comment. The form identifies the active call.
                source = render("mixed", form, name, "").encode()
                claims = {"uses": [form], "mentions": [name]}
            else:
                other = names[(index + 1 + int(key[16], 16) % 2) % len(names)]
                source = render(form, name, other, "f_" + key[17:25]).encode()
                active = form in {"direct", "alias", "wrapper", "mixed"}
                claims = {"uses": [name] if active else []}
            (sources / path).write_bytes(source)
            cases[path] = {
                "sha256": hashlib.sha256(source).hexdigest(),
                "form": form,
                "group": name,
                **claims,
            }
    manifest = {"suite": suite, "seed": seed, "cases": cases}
    (root / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    return manifest
