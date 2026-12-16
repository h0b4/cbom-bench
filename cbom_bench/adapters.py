"""Run a scanner against a detached source tree and bind completed rows to bytes."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ROLES, SUITES, USAGE, apps, suites
from .assets import HASH_IDS
from .inputs import parse_json, read_json, source_files, unique

__all__ = ["parse_json", "read_json", "scan", "unique"]


def scan(sources, adapter, suite=USAGE):
    """adapter(path) returns one role dictionary per completed file, or raises.

    The two original suites need exactly their roles in every row. A later
    suite accepts any of its roles, the same ones for every file, and scores
    only those.
    """
    if suite not in SUITES:
        raise ValueError("unknown suite")
    package = suites.load(suite)
    allowed = package.ROLES if package else ("uses", "mentions")[: 1 + (suite == ROLES)]
    vocabulary = package.VOCABULARY if package else HASH_IDS
    projects = getattr(package, "UNIT", "file") == "project"
    extensions = tuple(package.EXTENSIONS) if projects else (".py",)
    with TemporaryDirectory() as temp:
        directory = Path(temp) / "sources"
        directory.mkdir()
        digests = {}
        for name, data in source_files(sources).items():
            if not name.endswith(extensions) or not (package or "/" not in name):
                raise ValueError(f"unexpected input {name}")
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(data)
            digests[name] = hashlib.sha256(data).hexdigest()

        rows = adapter(directory)
        if not digests or not isinstance(rows, dict) or rows.keys() != digests.keys():
            raise ValueError("adapter must confirm every file")
        claimed = set(allowed)
        if package and isinstance(next(iter(rows.values())), dict):
            claimed = set(next(iter(rows.values())))
        if not claimed or not claimed <= set(allowed):
            raise ValueError(f"adapter roles must come from {', '.join(allowed)}")
        files = {}
        for name, row in rows.items():
            if not isinstance(row, dict) or row.keys() != claimed:
                raise ValueError(f"incomplete adapter result for {name}")
            for values in row.values():
                if (
                    not isinstance(values, list)
                    or len(values) != len(set(values))
                    or any(value not in vocabulary for value in values)
                ):
                    raise ValueError(f"invalid claims for {name}")
            path = directory / name
            if (
                path.is_symlink()
                or hashlib.sha256(path.read_bytes()).hexdigest() != digests[name]
            ):
                raise ValueError(f"scanner changed {name}")
            files[name] = {"sha256": digests[name], **row}
        if package:
            roles = [role for role in allowed if role in claimed]
            if projects:
                # A bill of materials answers for the project. Fold its files.
                files = apps.fold(files, digests, roles)
            return {"suite": suite, "roles": roles, "files": files}
        return {"suite": suite, "files": files} if suite == ROLES else files
