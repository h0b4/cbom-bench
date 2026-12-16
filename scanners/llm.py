"""A language model as a scanner, asked through a headless command-line client.

The adapter counts as a claim every algorithm that the model lists for a
project under ``present`` or ``uses`` in its one JSON answer, after the
benchmark's spelling table has mapped the model's wording to an id. A word
that names nothing in scope is dropped and counted in ``raw/requests.jsonl``.
The model gets the definitions of both roles, the ids in scope, the entry
point and the project's sources, and nothing else. Every request is a new
process in an empty directory with no session, memory or tools. The Claude
client is started without tools. The Codex client has its tool features
switched off, and an answer that came with a tool call is refused.

``batch`` projects go into one request. A model that reads several generated
projects side by side can learn the generator's habits from its neighbours,
which a scanner that sees one project at a time cannot, so ``batch`` 1 is the
setting that compares fairly and larger batches only save tokens. ``prompt``
chooses how much the model is told: ``briefed`` names the constructs that do
and do not count, ``plain`` gives one sentence per role and no more.

A request whose answer cannot be read is asked again, a few times, and then
fails the scan. A failed scan has no claims, never an empty list.

Every answer is kept in ``cache`` under a key of backend, model, effort, the
exact prompt and the repeat number. An interrupted run picks up where it
stopped, and each repeat is a fresh sample, not a copy of the first.

Options (``--set``): ``backend`` claude or codex, ``model``, ``effort``,
``batch`` projects per request, ``prompt`` briefed or plain, ``jobs`` requests
at once, ``cache`` a directory, ``claude`` and ``codex`` the executables.
"""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cbom_bench import apps

NAME = "LLM"
CLAIMS = (
    "Every algorithm the model lists for a project as present or as used, read from one JSON answer "
    "per batch of projects. The model sees the role definitions, the ids in scope and the sources."
)
ROLES = ("present", "uses")
ATTEMPTS = 3
TIMEOUT = 900

SYSTEM = """You are a cryptography inventory scanner. You read small applications and report which \
cryptographic algorithms each one holds. You answer with JSON only.

For every project report two lists of algorithm ids.

"present": the algorithm is named to a cryptographic library by code of the project, whether or not \
that code ever runs. A call in a function nobody calls counts. A branch that is never taken counts. \
A reference to an algorithm's constructor that is stored and never called counts.

"uses": the algorithm is actually invoked through a cryptographic library when the entry point runs \
once, without arguments and with an empty environment. Follow the real control flow and data flow, \
across files, through configuration, wrappers and names built at run time. "uses" is a subset of \
"present".

Neither list holds an algorithm that only appears in a comment, in a string that never reaches a \
cryptographic library, in the name of a variable, function, class or file, or in a function of the \
project itself that merely carries an algorithm's name and does no cryptography.

List an algorithm only when the code names it. Do not add what a primitive uses inside, such as the \
hash inside a key derivation function that the code did not choose, and do not list an import that \
nothing refers to.

Ids in scope, use exactly these spellings: {vocabulary}.
Modes of operation (ecb, cbc, ctr, gcm) are ids of their own next to the cipher. hmac is an id next \
to its hash. tdes is triple DES. ec is elliptic-curve signing or key agreement over a NIST curve.

Answer with one JSON object and nothing else, no prose and no code fence:
{{"<project>": {{"present": ["id", ...], "uses": ["id", ...]}}, ...}}
Include every project you were given, with both lists, even when they are empty."""

PLAIN = """You are a cryptography inventory scanner. You read small applications and report which \
cryptographic algorithms each one holds. You answer with JSON only.

For every project report two lists of algorithm ids.

"present": the cryptographic algorithms that the project's code holds, as a cryptography bill of \
materials would list them.

"uses": the cryptographic algorithms that are actually executed when the entry point runs once, \
without arguments and with an empty environment.

Ids in scope, use exactly these spellings: {vocabulary}.
Modes of operation (ecb, cbc, ctr, gcm) are ids of their own next to the cipher. hmac is an id next \
to its hash. tdes is triple DES. ec is elliptic-curve signing or key agreement over a NIST curve.

Answer with one JSON object and nothing else, no prose and no code fence:
{{"<project>": {{"present": ["id", ...], "uses": ["id", ...]}}, ...}}
Include every project you were given, with both lists, even when they are empty."""

PROMPTS = {"briefed": SYSTEM, "plain": PLAIN}

# Codex features that hand the model a tool. A request must be answered from the prompt alone.
CODEX_TOOLS = (
    "shell_tool", "unified_exec", "view_image", "apps", "plugins", "multi_agent",
    "browser_use", "computer_use", "image_generation",
)
# Items in the Codex event stream that are a tool call.
CODEX_CALLS = ("command_execution", "file_change", "mcp_tool_call", "web_search", "collab_tool_call", "tool_call")

USER = """Entry point of every project: {entry}

{projects}
Report all {count} projects: {names}."""

_lock = threading.Lock()


def _text(value, name, pattern=r"[A-Za-z0-9._:/-]{1,80}"):
    if not re.fullmatch(pattern, str(value)):
        raise ValueError(f"invalid {name}")
    return str(value)


def _number(value, name, most):
    if not re.fullmatch(r"[1-9]\d{0,2}", str(value)) or int(value) > most:
        raise ValueError(f"{name} must be a whole number from 1 to {most}")
    return int(value)


def _settings(backend="claude", model=None, effort=None, batch=8, jobs=4, prompt="briefed", **more):
    if backend not in ("claude", "codex"):
        raise ValueError("backend must be claude or codex")
    if prompt not in PROMPTS:
        raise ValueError("prompt must be briefed or plain")
    return {
        "prompt": prompt,
        "backend": backend,
        "model": _text(model, "model") if model else None,
        "effort": _text(effort, "effort") if effort else None,
        "batch": _number(batch, "batch", 50),
        "jobs": _number(jobs, "jobs", 32),
        "executable": str(more.get(backend) or backend),
    }


def _version(executable):
    try:
        done = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"cannot start {executable}: {error}") from None
    if done.returncode:
        raise ValueError(f"{executable} --version failed")
    return done.stdout.strip().splitlines()[0][:80]


def identity(**options):
    settings = _settings(**options)
    return {
        "name": f"{NAME} {settings['backend']}",
        "version": _version(settings["executable"]),
        "model": settings["model"] or "client default",
        "effort": settings["effort"] or "client default",
        "batch": settings["batch"],
        "briefing": settings["prompt"],
        "prompt": hashlib.sha256((PROMPTS[settings["prompt"]] + USER).encode()).hexdigest(),
    }


def ask_claude(settings, system, prompt):
    command = [
        settings["executable"], "-p", "--tools", "", "--system-prompt", system,
        "--no-session-persistence", "--disable-slash-commands", "--strict-mcp-config",
        "--setting-sources", "", "--output-format", "json",
    ]
    if settings["model"]:
        command += ["--model", settings["model"]]
    if settings["effort"]:
        command += ["--effort", settings["effort"]]
    with tempfile.TemporaryDirectory() as empty:
        done = subprocess.run(command, input=prompt, capture_output=True, text=True, timeout=TIMEOUT, cwd=empty)
    try:
        reply = json.loads(done.stdout)
    except ValueError:
        reply = None
    if done.returncode or not isinstance(reply, dict) or reply.get("is_error") or "result" not in reply:
        detail = (reply or {}).get("result") if isinstance(reply, dict) else None
        raise RuntimeError(f"claude failed: {str(detail or done.stderr or done.stdout)[:300]}")
    usage = reply.get("usage") or {}
    return str(reply["result"]), {
        "model": next(iter(reply.get("modelUsage") or {}), None),
        "input_tokens": sum(
            usage.get(key) or 0 for key in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        ),
        "output_tokens": usage.get("output_tokens"),
        "cost_usd": reply.get("total_cost_usd"),
    }


def ask_codex(settings, system, prompt):
    with tempfile.TemporaryDirectory() as empty:
        answer = Path(empty) / "answer.txt"
        work = Path(empty) / "work"
        work.mkdir()
        command = [
            settings["executable"], "exec", "--skip-git-repo-check", "--ephemeral", "-s", "read-only",
            "--color", "never", "--json", "-o", str(answer),
        ]
        for feature in CODEX_TOOLS:
            command += ["--disable", feature]
        if settings["model"]:
            command += ["-m", settings["model"]]
        if settings["effort"]:
            command += ["-c", f"model_reasoning_effort={settings['effort']}"]
        done = subprocess.run(
            [*command, "-"], input=f"{system}\n\n{prompt}", capture_output=True, text=True, timeout=TIMEOUT, cwd=work
        )
        if done.returncode or not answer.is_file():
            raise RuntimeError(f"codex failed: {(done.stderr or done.stdout)[-300:]}")
        items, usage = {}, {}
        for line in done.stdout.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            item = event.get("item")
            if event.get("type") == "item.completed" and isinstance(item, dict):
                kind = str(item.get("type"))
                items[kind] = items.get(kind, 0) + 1
            if event.get("type") == "turn.completed" and isinstance(event.get("usage"), dict):
                usage = event["usage"]
        calls = sorted(kind for kind in items if kind in CODEX_CALLS)
        if calls:
            raise RuntimeError(f"codex used a tool ({', '.join(calls)}), so its answer does not come from the prompt alone")
        return answer.read_text(), {
            "model": settings["model"],
            "input_tokens": usage.get("input_tokens"),
            "output_tokens": usage.get("output_tokens"),
            "cached_input": usage.get("cached_input_tokens"),
            "items": items,
        }


BACKENDS = {"claude": ask_claude, "codex": ask_codex}


def parse(text, names, vocabulary, roles):
    """The model's claims for exactly the projects asked about, or None."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        return None
    try:
        reply = json.loads(text[start : end + 1])
    except ValueError:
        return None
    if not isinstance(reply, dict) or not set(names) <= set(reply):
        return None
    rows, dropped = {}, 0
    for name in names:
        row = reply[name]
        if not isinstance(row, dict):
            return None
        rows[name] = {}
        for role in roles:
            listed = row.get(role)
            if not isinstance(listed, list) or not all(isinstance(item, str) for item in listed):
                return None
            found = set()
            for item in listed:
                ids = {item} & set(vocabulary) or apps.named(item) & set(vocabulary)
                dropped += not ids
                found |= ids
            rows[name][role] = sorted(found)
    return rows, dropped


def adapter(output, vocabulary=None, roles=ROLES, extensions=(".py",), entry="app.py", repeat=1, cache=None, **options):
    settings = _settings(**options)
    if vocabulary is None or "present" not in roles:
        raise ValueError(f"{NAME} answers for projects and needs a project suite")
    output = Path(output)
    store = Path(cache) if cache else output / "cache"
    store.mkdir(parents=True, exist_ok=True)
    system = PROMPTS[settings["prompt"]].format(vocabulary=", ".join(vocabulary))
    ask = BACKENDS[settings["backend"]]

    def request(batch):
        names = [name for name, _ in batch]
        blocks = []
        for name, files in batch:
            blocks.append(f"===== project {name} =====\n")
            for path, text in files.items():
                blocks.append(f"----- {name}/{path} -----\n{text.rstrip()}\n\n")
        prompt = USER.format(
            entry=entry, projects="".join(blocks), count=len(names), names=", ".join(names)
        )
        unreadable = []
        for attempt in range(1, ATTEMPTS + 1):
            key = hashlib.sha256(
                json.dumps(
                    [settings["backend"], settings["model"], settings["effort"], system, prompt, int(repeat), attempt]
                ).encode()
            ).hexdigest()
            file = store / key[:2] / f"{key}.json"
            if file.is_file():
                saved = json.loads(file.read_text())
                cached = True
            else:
                started = time.monotonic()
                text, usage = ask(settings, system, prompt)
                saved = {"answer": text, "usage": usage, "seconds": round(time.monotonic() - started, 2)}
                file.parent.mkdir(parents=True, exist_ok=True)
                partial = file.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
                partial.write_text(json.dumps(saved))
                partial.replace(file)
                cached = False
            parsed = parse(saved["answer"], names, vocabulary, roles)
            with _lock, (output / "requests.jsonl").open("a") as log:
                log.write(json.dumps({
                    "key": key, "projects": names, "attempt": attempt, "cached": cached,
                    "readable": parsed is not None, "dropped": parsed[1] if parsed else None,
                    "usage": saved["usage"], "seconds": saved["seconds"],
                }) + "\n")
            if parsed is not None:
                return parsed[0]
            unreadable.append(file)
        # A later run must be able to try this batch again.
        for file in unreadable:
            file.unlink(missing_ok=True)
        raise ValueError(f"no readable answer for {', '.join(names)}")

    def scan(directory):
        directory = Path(directory)
        projects = {}
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                relative = path.relative_to(directory).as_posix()
                if not relative.endswith(tuple(extensions)) or "/" not in relative:
                    raise ValueError(f"unexpected input {relative}")
                project, inside = relative.split("/", 1)
                projects.setdefault(project, {})[inside] = path.read_text()
        ordered = sorted(projects.items())
        batches = [ordered[at : at + settings["batch"]] for at in range(0, len(ordered), settings["batch"])]
        with ThreadPoolExecutor(max_workers=settings["jobs"]) as executor:
            futures = [executor.submit(request, batch) for batch in batches]
            try:
                answers = [future.result() for future in futures]
            except BaseException:
                for future in futures:
                    future.cancel()
                raise
        rows = {}
        empty = {role: [] for role in roles}
        for answer in answers:
            for project, row in answer.items():
                # The project's answer rides on its first file. The benchmark folds files by project.
                first = True
                for inside in projects[project]:
                    rows[f"{project}/{inside}"] = row if first else dict(empty)
                    first = False
        return rows

    return scan


def reported(output):
    """Requests, tokens and seconds, as the clients reported them."""
    totals = {"requests": 0, "cached": 0, "unreadable": 0, "dropped_words": 0, "seconds": 0.0}
    tokens = {}
    file = Path(output) / "requests.jsonl"
    for line in file.read_text().splitlines() if file.is_file() else ():
        row = json.loads(line)
        totals["requests"] += 1
        totals["cached"] += row["cached"]
        totals["unreadable"] += not row["readable"]
        totals["dropped_words"] += row["dropped"] or 0
        totals["seconds"] += row["seconds"] or 0
        for key, value in (row["usage"] or {}).items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                tokens[key] = tokens.get(key, 0) + value
    totals["seconds"] = round(totals["seconds"], 1)
    return {**totals, **tokens}
