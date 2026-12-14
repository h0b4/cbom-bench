"""Read JSON and source trees exactly, without guessing past anything odd."""

import hashlib
import json
import os
from pathlib import Path

INVENTORY = "cbom-bench/inventory/v1"


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate JSON key")
    return dict(items)


def parse_json(text):
    """A document with a repeated key has no single meaning. Refuse it."""
    return json.loads(text, object_pairs_hook=unique)


def read_json(path):
    return parse_json(Path(path).read_text(encoding="utf-8"))


def refuse(error):
    raise ValueError(f"unreadable input {error.filename}") from error


def source_files(sources: Path):
    """Every regular file under a source tree by POSIX relative path.

    A link, an unreadable directory or an empty directory stops the walk. A
    tree that cannot be listed in full has no complete inventory.
    """
    sources = Path(sources)
    if sources.is_symlink() or not sources.is_dir():
        raise ValueError("expected a sources directory")
    files = {}
    for folder, directories, names in os.walk(sources, onerror=refuse):
        here = Path(folder)
        if here != sources and not directories and not names:
            raise ValueError(f"unexpected input {here.relative_to(sources).as_posix()}")
        for entry in (*directories, *names):
            file = here / entry
            name = file.relative_to(sources).as_posix()
            if file.is_symlink() or not (file.is_dir() or file.is_file()):
                raise ValueError(f"unexpected input {name}")
            if entry in names:
                files[name] = file.read_bytes()
    return dict(sorted(files.items()))


def inventory(digests):
    """Identify scanner-visible inputs without naming the suite, seed or truth.

    ``digests`` maps each relative path to the SHA-256 of its bytes. One line
    per file in path order, ``<digest>  <path>``. Identical bytes under two
    paths stay two entries.
    """
    lines = "".join(f"{digests[path]}  {path}\n" for path in sorted(digests))
    return {
        "encoding": INVENTORY,
        "files": len(digests),
        "sha256": hashlib.sha256(lines.encode()).hexdigest(),
    }


def digests(files):
    return {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
