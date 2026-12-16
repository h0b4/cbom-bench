"""Build source trees and a private statement of intent."""

import hashlib
import json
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


def generate(root: Path, seed: int, suite=USAGE, *, cbom=None):
    if suite not in SUITES:
        raise ValueError("unknown suite")
    names = HASH_IDS if cbom is None else catalog_ids(cbom)
    built = suites.part(suite, "generate").build(seed) if suites.load(suite) else {}
    sources = root / "sources"
    root.mkdir(parents=True, exist_ok=False)
    sources.mkdir()
    cases = {}
    if getattr(suites.load(suite), "UNIT", "file") == "project":
        # One case per project directory. Its digest covers every file in it.
        for project, (files, intent) in built.items():
            digests = {}
            for inside, source in files.items():
                file = sources / project / inside
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(source)
                digests[inside] = hashlib.sha256(source).hexdigest()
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
