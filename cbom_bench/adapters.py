"""Run a scanner against a detached source tree and bind completed rows to bytes."""

import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ROLES, SUITES, USAGE, apps, suites
from .assets import HASH_IDS
from .inputs import parse_json, read_json, source_files, unique

__all__ = ["parse_json", "read_json", "scan", "unique"]


def scan(sources, adapter, suite=USAGE, *, each=None, timings=None, jobs=1):
    """adapter(path) returns one role dictionary per completed file, or raises.

    The two original suites need exactly their roles in every row. A later
    suite accepts any of its roles, the same ones for every file, and scores
    only those.

    With ``each``, every project is scanned on its own: ``each(project)``
    returns the adapter for that project, which sees a tree that holds that
    project and nothing else. ``timings`` then receives the files, bytes and
    seconds of every project. One project that fails fails the scan. ``jobs``
    projects run at once, which suits a scanner that waits on a remote service
    and would distort the time of one that works on this machine.
    """
    if suite not in SUITES:
        raise ValueError("unknown suite")
    package = suites.load(suite)
    allowed = package.ROLES if package else ("uses", "mentions")[: 1 + (suite == ROLES)]
    vocabulary = package.VOCABULARY if package else HASH_IDS
    projects = getattr(package, "UNIT", "file") == "project"
    extensions = tuple(package.EXTENSIONS) if projects else (".py",)
    if each is not None and not projects:
        raise ValueError("only a project suite is scanned one project at a time")
    with TemporaryDirectory() as temp:
        trees, digests = {}, {}
        for name, data in source_files(sources).items():
            if not name.endswith(extensions) or not (package or "/" not in name):
                raise ValueError(f"unexpected input {name}")
            tree = Path(temp) / (name.partition("/")[0] if each else "all") / "sources"
            trees.setdefault(tree, []).append(name)
            (tree / name).parent.mkdir(parents=True, exist_ok=True)
            (tree / name).write_bytes(data)
            digests[name] = hashlib.sha256(data).hexdigest()

        def one(item):
            tree, names = item
            project = names[0].partition("/")[0]
            started = time.monotonic()
            found = (each(project) if each else adapter)(tree)
            seconds = time.monotonic() - started
            if not isinstance(found, dict) or found.keys() != set(names):
                raise ValueError("adapter must confirm every file")
            for name in names:
                path = tree / name
                if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digests[name]:
                    raise ValueError(f"scanner changed {name}")
            size = sum((tree / name).stat().st_size for name in names)
            return project, found, {"files": len(names), "bytes": size, "seconds": round(seconds, 3)}

        rows, workers = {}, max(1, jobs if each else 1)
        if workers == 1:
            # In turn, so that nothing more is started once one project has failed.
            results = map(one, trees.items())
        else:
            executor = ThreadPoolExecutor(max_workers=workers)
            futures = [executor.submit(one, item) for item in trees.items()]
            results = (future.result() for future in futures)
        try:
            for project, found, timing in results:
                rows.update(found)
                if each and timings is not None:
                    timings[project] = timing
        finally:
            if workers > 1:
                executor.shutdown(wait=True, cancel_futures=True)
        if not digests or rows.keys() != digests.keys():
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
            files[name] = {"sha256": digests[name], **row}
        if package:
            roles = [role for role in allowed if role in claimed]
            if projects:
                # A bill of materials answers for the project. Fold its files.
                files = apps.fold(files, digests, roles, apps.units(package))
            return {"suite": suite, "roles": roles, "files": files}
        return {"suite": suite, "files": files} if suite == ROLES else files
