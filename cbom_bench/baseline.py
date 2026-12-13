"""Source-only keyword scanner for exercising the submission contract."""

import hashlib
import re
from pathlib import Path

from . import ROLES, USAGE


def keywords(sources: Path, suite=USAGE):
    if suite not in (USAGE, ROLES):
        raise ValueError("unknown suite")
    files = {}
    for file in sorted(sources.glob("*.py")):
        data = file.read_bytes()
        text = data.decode().lower()
        files[file.name] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "uses": sorted(set(re.findall(r"\bsha(?:256|384|512)\b", text))),
        }
        if suite == ROLES:
            files[file.name]["mentions"] = []
    return {"suite": suite, "files": files} if suite == ROLES else files
