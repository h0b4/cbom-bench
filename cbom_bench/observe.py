"""Run each verified fixture once and record the hash constructors it invokes.

This is the only module that executes fixture code. ``observe`` and
``observed_manifest`` do so only after ``cbom_bench.verify.verified_manifest``
has accepted every byte of the suite. ``run_file`` is the mechanism beneath
them. It verifies nothing, so call it only on a program you would run anyway.
The static verifiers admit a closed language of exact text shapes, and that is
what makes execution safe. The child process below is isolated for hygiene and
repeatability. It is not a sandbox. When verification fails nothing runs.

The workload is ``run-module-as-main``: the module is executed once as the
entry point with its directory importable; nothing else is called.

An observation answers one question for one file under that workload. A
recorded call establishes execution. A file that ran to completion without a
recorded call is a negative for this workload only. A file that could not be
observed stays unknown and is reported as ``None``, never as an empty list.

The tracer sees ``hashlib`` alone. It replaces the in-scope constructor
attributes and ``hashlib.new`` before the fixture starts. A fixture that
imports a module from outside the standard library and its own source tree
could reach an algorithm by a route the tracer does not see, so its
observation is unknown whether or not that module is installed.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from . import suites
from .inputs import source_files
from .verify import VECTORS, require, verified_manifest

WORKLOAD = "run-module-as-main"
# Vocabulary ids with a constructor attribute of the same name on hashlib.
CONSTRUCTORS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")

# Runs in the child as ``python -I -S -B -c TRACER target tree report id...``.
# Without ``site`` no installed package is importable and no startup file can
# load one first, so the result does not depend on the environment.
# The observation goes to the report file, which is outside the source tree
# and is written only after the fixture returns. Standard output is not read.
TRACER = r"""
import hashlib, json, os, runpy, sys

target, tree, report, names = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
seen = set()


def record(name, original):
    def constructor(*args, **kwargs):
        seen.add(name)
        return original(*args, **kwargs)
    return constructor


def by_name(original):
    def new(*args, **kwargs):
        name = args[0] if args else kwargs.get("name")
        result = original(*args, **kwargs)
        # Ask the object which algorithm it is. Spellings such as SHA-256 vary.
        resolved = str(getattr(result, "name", name)).lower().replace("-", "")
        if resolved in names:
            seen.add(resolved)
        return result
    return new


for name in names:
    if hasattr(hashlib, name):
        setattr(hashlib, name, record(name, getattr(hashlib, name)))
hashlib.new = by_name(hashlib.new)

here = os.path.dirname(target)
inside = os.path.realpath(tree) + os.sep
sys.argv[:] = [target]
sys.path.insert(0, here)
loaded = set(sys.modules)
try:
    runpy.run_path(target, run_name="__main__")
except ImportError as error:
    root = (error.name or "").partition(".")[0]
    local = os.path.exists(os.path.join(here, root + ".py")) or os.path.isdir(
        os.path.join(here, root)
    )
    if not root or root in sys.stdlib_module_names or local:
        raise
    result = {"missing": root}
else:
    foreign = set()
    for name in set(sys.modules) - loaded:
        root = name.partition(".")[0]
        origin = getattr(sys.modules.get(name), "__file__", None)
        local = origin and os.path.realpath(origin).startswith(inside)
        if root not in sys.stdlib_module_names and not local:
            foreign.add(root)
    result = {"invoked": sorted(seen), "foreign": sorted(foreign)}
with open(report, "w") as file:
    json.dump(result, file)
"""


def observable(vocabulary):
    """The ids the tracer can observe. It makes no claim about any other id."""
    return sorted(set(vocabulary) & set(CONSTRUCTORS))


def environment():
    """Nothing from the caller. Windows cannot start Python without SYSTEMROOT."""
    return {key: os.environ[key] for key in ("SYSTEMROOT",) if key in os.environ}


def write_tree(tree, files):
    for name, data in files.items():
        file = tree / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)


def run_file(path, vocabulary, timeout=30, *, sources=None):
    """Run one file under the workload and return the sorted ids it invoked.

    ``sources`` is the tree the file belongs to and defaults to its directory.
    The whole tree is copied to a temporary directory and the copy is run, so
    nothing the program writes reaches the original. ``None`` means the file
    could not be observed: it needs a package that is not installed, or it
    imported one the tracer does not instrument. Any other failure, a non-zero
    exit, an early exit or a timeout raises ``ValueError`` naming the file.
    """
    path = Path(path)
    sources = path.parent if sources is None else Path(sources)
    name = path.relative_to(sources).as_posix()
    files = source_files(sources)
    require(name in files, f"not a source file {name}")
    names = observable(vocabulary)
    with tempfile.TemporaryDirectory(prefix="cbom-bench-run-") as tmp:
        tree, report = Path(tmp, "sources"), Path(tmp, "observation.json")
        write_tree(tree, files)
        target = tree / name
        command = [sys.executable, "-I", "-S", "-B", "-c", TRACER]
        command += [str(target), str(tree), str(report), *names]
        try:
            done = subprocess.run(
                command,
                cwd=target.parent,
                env=environment(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise ValueError(f"execution timed out {name}") from None
        if done.returncode:
            lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
            detail = lines[-1] if lines else f"exit status {done.returncode}"
            raise ValueError(f"execution failed {name}: {detail}")
        try:
            result = json.loads(report.read_text())
        except (OSError, ValueError):
            raise ValueError(f"execution did not complete {name}") from None
    if "missing" in result or result.get("foreign"):
        return None
    invoked = result.get("invoked")
    require(
        isinstance(invoked, list) and set(invoked) <= set(names),
        f"malformed observation {name}",
    )
    return sorted(invoked)


def observed_manifest(root, timeout=30):
    """Verify statically, then run every file. Return the manifest and observations."""
    root = Path(root)
    manifest = verified_manifest(root)
    cases = manifest["cases"]
    package = suites.load(manifest["suite"])
    vocabulary = package.VOCABULARY if package else tuple(VECTORS)
    seen = set(observable(vocabulary))
    # Run exactly the bytes verification accepted, from a private snapshot.
    files = source_files(root / "sources")
    require(set(files) == set(cases), "source set mismatch")
    for path, data in files.items():
        require(
            hashlib.sha256(data).hexdigest() == cases[path]["sha256"],
            f"changed source {path}",
        )
    observed = {}
    with tempfile.TemporaryDirectory(prefix="cbom-bench-verified-") as tmp:
        snapshot = Path(tmp)
        write_tree(snapshot, files)
        for path in sorted(cases):
            ran = run_file(snapshot / path, vocabulary, timeout, sources=snapshot)
            static = sorted(set(cases[path]["uses"]) & seen)
            require(
                ran is None or ran == static,
                f"static and runtime answers disagree {path}: "
                f"static {static}, runtime {ran}",
            )
            observed[path] = ran
    return manifest, observed


def observe(root, timeout=30):
    """Observations by path: sorted ids, or ``None`` where a file could not be observed."""
    return observed_manifest(root, timeout)[1]
