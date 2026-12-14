"""Source-only keyword scanner for exercising the submission contract."""

import hashlib
import re
from pathlib import Path

from . import ROLES, SUITES, USAGE, VERSION, suites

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


def adapter(output):
    """The baseline as a run adapter. It claims usage and no other role."""

    def invoke(directory):
        files = keywords(directory)
        return {name: {"uses": row["uses"]} for name, row in files.items()}

    return invoke
