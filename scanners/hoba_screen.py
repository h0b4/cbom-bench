"""Hoba's keyword screen alone, through ``hoba screen --json``.

Options
  executable  path to the ``hoba`` command (required)

The screen lists places that name cryptography. Hoba states that these are
places to look and not confirmed uses. Counting them as usage claims is this
adapter's choice, made to show what the screen contributes before any
classifier reads the code.
"""

import json
import subprocess

from cbom_bench.assets import normalize_hash

from .hoba import OUT_OF_SCOPE

NAME = "hoba-screen"
CLAIMS = (
    "Each keyword match tagged SHA-2 that names SHA-256, SHA-384 or SHA-512 is one "
    "usage claim for its file. Hoba presents these matches as unconfirmed."
)


def rows(result, names):
    """names lists every input file. The screen must report having read them all."""
    if result.get("tool") != "hoba-sec" or result.get("files") != len(names):
        raise ValueError("incomplete Hoba screen")
    found = {name: set() for name in names}
    for sign in result["signs"]:
        if sign["file"] not in found:
            raise ValueError(f"unexpected file {sign['file']}")
        if sign["tag"] == "sha2":
            if not sign["variants"]:
                raise ValueError(f"unresolved SHA-2 variant in {sign['file']}")
            for variant in sign["variants"]:
                if variant not in OUT_OF_SCOPE:
                    found[sign["file"]].add(normalize_hash(variant).identifier)
    return {name: {"uses": sorted(values)} for name, values in found.items()}


def identity(executable):
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout.strip()
    return {"name": NAME, "version": version, "settings": {"command": "screen --json"}}


def adapter(output, executable):
    def invoke(directory):
        result = subprocess.run(
            [str(executable), "screen", "--json", str(directory)],
            capture_output=True, text=True, timeout=600, check=True,
        )
        (output / "screen.json").write_text(result.stdout)
        names = sorted(
            file.relative_to(directory).as_posix()
            for file in directory.rglob("*")
            if file.is_file()
        )
        return rows(json.loads(result.stdout), names)

    return invoke
