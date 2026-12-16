"""Source-only keyword scanner for exercising the submission contract."""

import hashlib
import re
from pathlib import Path

from . import ROLES, SUITES, USAGE, VERSION, apps, suites

NAME = "keywords"
CLAIMS = "Each sha256, sha384 or sha512 anywhere in a file is one usage claim."


def keywords(sources: Path, suite=USAGE):
    if suite not in SUITES:
        raise ValueError("unknown suite")
    files = {}
    for file in sorted(sources.rglob("*.py")):
        data = file.read_bytes()
        text = data.decode().lower()
        files[file.relative_to(sources).as_posix()] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "uses": sorted(set(re.findall(r"\bsha(?:256|384|512)\b", text))),
        }
        if suite == ROLES:
            files[file.name]["mentions"] = []
    if suites.load(suite):
        # Every match is a usage claim. The baseline makes no other kind.
        return {"suite": suite, "roles": ["uses"], "files": files}
    return {"suite": suite, "files": files} if suite == ROLES else files


def identity():
    return {"name": NAME, "version": VERSION, "settings": {}}


def spelled(directory, vocabulary):
    """Every vocabulary id that any text in a file spells, for any language."""
    return {
        file.relative_to(directory).as_posix(): sorted(
            apps.named(file.read_text(encoding="utf-8")) & set(vocabulary)
        )
        for file in sorted(directory.rglob("*"))
        if file.is_file()
    }


def adapter(output, vocabulary=None, roles=("uses",)):
    """The baseline as a run adapter. It claims one role and no other.

    In a project suite every spelling of an algorithm anywhere in a file is
    one claim that the algorithm is present.
    """

    def invoke(directory):
        if "present" in roles:
            return {name: {"present": ids} for name, ids in spelled(directory, vocabulary).items()}
        files = keywords(directory)
        return {name: {"uses": row["uses"]} for name, row in files.items()}

    return invoke
