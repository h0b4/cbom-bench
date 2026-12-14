"""Hoba's keyword screen alone, through ``hoba screen --json``.

Options
  executable  path to the ``hoba`` command (required)

The screen lists places that name cryptography. Hoba states that these are
places to look and not confirmed uses. Counting them as usage claims is this
adapter's choice, made to show what the screen contributes before any
classifier reads the code.
"""

import subprocess

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json

from ._local import file_name, inputs
from .hoba import algorithms

NAME = "hoba-screen"
CLAIMS = (
    "Each keyword match naming an in-scope hash is one usage claim for its file. "
    "Hoba presents these matches as unconfirmed."
)


def rows(result, names, vocabulary=HASH_IDS, *, directory="sources"):
    """The screen reports a total file count, with paths only for matches."""
    if (
        result.get("tool") != "hoba-sec"
        or result.get("files") != len(names)
        or not isinstance(result.get("signs"), list)
    ):
        raise ValueError("incomplete Hoba screen")
    found = {name: set() for name in names}
    for sign in result["signs"]:
        try:
            name = file_name(sign["file"], found, directory)
        except ValueError as exc:
            raise ValueError(f"unexpected file {sign['file']}") from exc
        found[name].update(algorithms(sign["tag"], sign.get("variants"), vocabulary))
    return {name: {"uses": sorted(values)} for name, values in found.items()}


def identity(executable):
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout.strip()
    return {"name": NAME, "version": version, "settings": {"command": "screen --json"}}


def adapter(output, executable, vocabulary=HASH_IDS):
    def invoke(directory):
        names = inputs(directory)
        result = subprocess.run(
            [str(executable), "screen", "--json", str(directory)],
            capture_output=True, text=True, timeout=600, check=True,
        )
        (output / "screen.json").write_text(result.stdout)
        return rows(parse_json(result.stdout), names, vocabulary, directory=directory)

    return invoke
