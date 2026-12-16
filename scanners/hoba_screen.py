"""Hoba's keyword screen alone, through ``hoba screen --json``.

Options
  executable  path to the ``hoba`` command (required)

The screen lists places that name cryptography. Hoba states that these are
places to look and not confirmed uses. Counting them as claims is this
adapter's choice, made to show what the screen contributes before any
classifier reads the code.

What is read from a match: ``tag`` and ``variants``. The tag names the
algorithm or a family, as ``scanners.hoba`` describes. A variant such as
``SHA-256``, ``3DES`` or ``Ed25519`` picks the member of a family. In a
project suite a variant such as ``HMAC-SHA-256`` also lists the hash or the
block mode it spells, and a family match without a variant is left out.

The screen prints the number of files it read and paths only for matches.
That number must equal the number of files given.
"""

import subprocess

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json

from ._local import claimed, file_name, inputs
from .hoba import algorithms, present

NAME = "hoba-screen"
CLAIMS = (
    "Each keyword match that names an in-scope algorithm is one claim for its file: of "
    "usage in a file suite, of presence in a project suite. The tag names the "
    "algorithm. For the family tags sha2, sha3, blake2, des and curve25519 a variant "
    "must name the member, and in a project suite a match without one is left out. "
    "There a hash or mode that a variant spells counts too. Hoba presents these "
    "matches as unconfirmed."
)


def rows(result, names, vocabulary=HASH_IDS, *, directory="sources", roles=("uses",)):
    """The screen reports a total file count, with paths only for matches."""
    if (
        result.get("tool") != "hoba-sec"
        or result.get("files") != len(names)
        or not isinstance(result.get("signs"), list)
    ):
        raise ValueError("incomplete Hoba screen")
    role = claimed(roles)
    found = {name: set() for name in names}
    for sign in result["signs"]:
        try:
            name = file_name(sign["file"], found, directory)
        except ValueError as exc:
            raise ValueError(f"unexpected file {sign['file']}") from exc
        variants = sign.get("variants")
        if role == "present":
            variants = [] if variants is None else variants
            found[name].update(present(sign["tag"], variants, variants, vocabulary))
        else:
            found[name].update(algorithms(sign["tag"], variants, vocabulary))
    return {name: {role: sorted(values)} for name, values in found.items()}


def identity(executable):
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout.strip()
    return {"name": NAME, "version": version, "settings": {"command": "screen --json"}}


def adapter(output, executable, vocabulary=HASH_IDS, roles=("uses",)):
    def invoke(directory):
        names = inputs(directory)
        result = subprocess.run(
            [str(executable), "screen", "--json", str(directory)],
            capture_output=True, text=True, timeout=1800, check=True,
        )
        (output / "screen.json").write_text(result.stdout)
        return rows(
            parse_json(result.stdout), names, vocabulary, directory=directory, roles=roles
        )

    return invoke
