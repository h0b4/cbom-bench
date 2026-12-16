"""A portable record of one scanner execution, written even when the scan fails.

The record names what ran on which bytes and which files it left behind. It
holds no seed, case label or expected answer, so it can travel with the raw
output. A score is a separate file that anyone can recompute from the claims.
"""

import hashlib
import json
import os
import platform
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import VERSION

SCHEMA = "cbom-bench/attempt/v1"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def benchmark():
    """The release and, in a checkout, the exact commit. Unknown stays null."""
    here = Path(__file__).resolve().parent.parent
    commit = modified = None
    try:
        git = ["git", "-C", str(here)]
        inside = subprocess.run(
            [*git, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.strip()
        if Path(inside) == here:
            commit = subprocess.run(
                [*git, "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=10, check=True,
            ).stdout.strip()
            modified = bool(
                subprocess.run(
                    [*git, "status", "--porcelain", "--untracked-files=no", "--", "cbom_bench"],
                    capture_output=True, text=True, timeout=10, check=True,
                ).stdout.strip()
            )
    except (OSError, subprocess.SubprocessError):
        pass
    return {"name": "cbom-bench", "version": VERSION, "commit": commit, "modified": modified}


def answer(command):
    """A tool's output, or nothing when the tool is missing or unhappy."""
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def hardware():
    """What the scan ran on, as far as the machine says. Unknown stays null.

    It names no host or user. The load is the one-minute average when the
    attempt starts, and the GPU load the busiest GPU's percentage then: a
    busy machine explains a slow run.
    """
    models, listing = [], answer(["lscpu"])
    if not listing and Path("/proc/cpuinfo").is_file():
        listing = Path("/proc/cpuinfo").read_text()
    for line in listing.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() == "model name" and value.strip() not in models:
            models.append(value.strip())
    memory = None
    try:
        memory = round(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 2**30, 1)
    except (AttributeError, OSError, ValueError):
        pass
    try:
        load = round(os.getloadavg()[0], 2)
    except (AttributeError, OSError):
        load = None
    gpus, busy = [], []
    for line in answer(["nvidia-smi", "--query-gpu=name,utilization.gpu", "--format=csv,noheader,nounits"]).splitlines():
        name, _, used = line.rpartition(",")
        if name.strip():
            gpus.append(name.strip())
            busy += [int(used)] if used.strip().isdigit() else []
    return {
        "cpu": ", ".join(models) or platform.processor() or None,
        "cpus": os.cpu_count(),
        "memory_gb": memory,
        "gpus": gpus,
        "gpu_load": max(busy) if busy else None,
        "load": load,
    }


def start(suite, inputs, module, options, repeat, planned):
    return {
        "schema": SCHEMA,
        "id": str(uuid.uuid4()),
        "started": now(),
        "finished": None,
        "outcome": "running",
        "error": None,
        "repeat": repeat,
        "planned_repeats": planned,
        "benchmark": benchmark(),
        "suite": suite,
        "inputs": inputs,
        "scanner": None,
        "adapter": {
            "module": module.__name__,
            "claims": module.CLAIMS,
            # Names only. A value can be a credential or a private path. The
            # settings that affect results belong in the scanner identity.
            "options": sorted(options),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            **hardware(),
        },
        "artifacts": {},
    }


def finish(record, directory, outcome, error=None):
    """List every retained file by digest, then write the record beside them."""
    record.update(finished=now(), outcome=outcome, error=error)
    record["artifacts"] = {
        file.relative_to(directory).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
        for file in sorted(directory.rglob("*"))
        if file.is_file() and not file.is_symlink() and file != directory / "attempt.json"
    }
    (directory / "attempt.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    )
    return record
