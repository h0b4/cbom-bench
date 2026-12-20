"""The part of a Python repository a reader needs to see to list its cryptography.

A model that reads every file of a large repository pays for thousands of
files that hold nothing. ``keep`` chooses the files to send, with a parser
and no model:

* the entry point and every other file at the top of the repository,
* every file that spells an id in scope or the name of a cryptographic
  library anywhere in its text, comments and strings included,
* every file on an import path from the entry point to one of those,
* every file that one of the files on such a path imports directly, since a
  branch often turns on a value defined next door,
* and everything that a file naming a cryptographic library imports, however
  far, when the entry point can reach that file: a constructor it hands on is
  called by code that names nothing.

Imports are read from the syntax tree and resolved by path alone: against the
repository root, against every directory that holds a vendored package, and
for a relative import against the importing package. Nothing is executed and
no lock file is interpreted, so a dependency that could never load is still
resolved. A file that does not parse imports nothing.

This is the adapter's own choice of what to show, and a file it leaves out is
a file the model never sees. What it left out is written beside the answers.
"""

import ast
import re
from collections import deque

from cbom_bench import apps

LIBRARIES = re.compile(r"\b(hashlib|hmac|Crypto|Cryptodome|cryptography|nacl|ssl|secrets)\b")


def roots(paths):
    """Directories a top-level module name may be found in, the repository root first."""
    found = {""}
    for path in paths:
        parts = path.split("/")
        # ``<vendor>/<distribution>/<package>/...``: the distribution directory is an import root.
        if len(parts) >= 4:
            found.add("/".join(parts[:2]) + "/")
    return sorted(found)


def imported(path, text):
    """Dotted module names a file imports, as ``(level, name, members)``."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(0, alias.name, ()) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append((node.level, node.module or "", tuple(alias.name for alias in node.names)))
    return found


def resolve(path, level, name, members, paths, bases):
    """The files an import statement can mean, with the packages above them."""
    names = [name] + [f"{name}.{member}" if name else member for member in members if member != "*"]
    if level:
        package = path.split("/")[:-1]
        package = package[: len(package) - (level - 1)] if level > 1 else package
        starts = ["/".join(package) + "/" if package else ""]
    else:
        # A file inside a vendored distribution finds its own distribution first.
        own = [base for base in bases if base and path.startswith(base)]
        starts = own + [base for base in bases if base not in own]
    found = set()
    for dotted in names:
        parts = [part for part in dotted.split(".") if part]
        if not parts:
            continue
        for start in starts:
            hit = False
            for depth in range(1, len(parts) + 1):
                stem = start + "/".join(parts[:depth])
                for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
                    if candidate in paths:
                        found.add(candidate)
                        hit = True
            if hit:
                break
    return found


def graph(files):
    paths, bases = set(files), roots(files)
    edges = {path: set() for path in files}
    for path, text in files.items():
        for level, name, members in imported(path, text):
            edges[path] |= resolve(path, level, name, members, paths, bases) - {path}
    return edges


def reach(starts, edges):
    seen, queue = set(starts), deque(starts)
    while queue:
        for other in edges.get(queue.popleft(), ()):
            if other not in seen:
                seen.add(other)
                queue.append(other)
    return seen


def keep(files, vocabulary, entry="main.py"):
    """Paths of ``files`` (path inside the repository to text) worth showing a reader."""
    names = set(vocabulary)
    top = {path for path in files if "/" not in path}
    libraries = {path for path, text in files.items() if LIBRARIES.search(text)}
    hits = libraries | {path for path, text in files.items() if apps.named(text) & names}
    edges = graph(files)
    back = {path: set() for path in files}
    for path, others in edges.items():
        for other in others:
            back[other].add(path)
    forward = reach({entry} & set(files), edges)
    path = forward & reach(hits, back)
    beside = set().union(*(edges[file] for file in path)) if path else set()
    return top | hits | path | beside | reach(libraries & forward, edges)
