"""Read a source tree exactly as a scanner will see it."""

import hashlib
from pathlib import Path

INVENTORY = "cbom-bench/inventory/v1"


def source_files(sources: Path):
    """Every regular file under a source tree by POSIX relative path."""
    files = {}
    for file in sorted(sources.rglob("*")):
        name = file.relative_to(sources).as_posix()
        if file.is_symlink() or not (file.is_dir() or file.is_file()):
            raise ValueError(f"unexpected input {name}")
        if file.is_file():
            files[name] = file.read_bytes()
    return files


def inventory(files):
    """Identify scanner-visible inputs without naming the suite, seed or truth.

    One line per file in path order, ``<sha256 of bytes>  <relative path>``.
    Identical bytes under two paths stay two entries.
    """
    lines = "".join(
        f"{hashlib.sha256(files[path]).hexdigest()}  {path}\n" for path in sorted(files)
    )
    return {
        "encoding": INVENTORY,
        "files": len(files),
        "sha256": hashlib.sha256(lines.encode()).hexdigest(),
    }
