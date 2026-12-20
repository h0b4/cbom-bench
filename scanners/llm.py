"""A language model as a scanner, asked through a headless command-line client or over HTTP.

The adapter counts as a claim every algorithm that the model lists for a
project under ``present`` or ``uses`` in its one JSON answer, after the
benchmark's spelling table has mapped the model's wording to an id. A word
that names nothing in scope is dropped and counted in ``raw/requests.jsonl``.
The model gets the definitions of both roles, the ids in scope, the entry
point and the project's sources, and nothing else. Every request is a new
process in an empty directory with no session, memory or tools. The Claude
client is started without tools. The Codex client has its tool features
switched off, and an answer that came with a tool call is refused. The
``http`` backend posts to any server that speaks the OpenAI chat-completions
protocol, offers no tools and refuses an answer that carries a tool call.

``batch`` projects go into one request. A model that reads several generated
projects side by side can learn the generator's habits from its neighbours,
which a scanner that sees one project at a time cannot, so ``batch`` 1 is the
setting that compares fairly and larger batches only save tokens. ``prompt``
chooses how much the model is told: ``briefed`` names the constructs that do
and do not count, ``plain`` gives one sentence per role and no more, and
``compact`` gives the rules of ``briefed`` in far fewer words and asks for
the shortest answer, ``used`` and ``unused`` ids per project, so that
``present`` is their union and ``uses`` the first list.

A request whose answer cannot be read is asked again, a few times, and then
fails the scan. A failed scan has no claims, never an empty list. Each
unreadable answer is kept under ``raw/unreadable``.

Every answer is kept in ``cache`` under a key of backend, model, effort, the
exact prompt and the repeat number, and for ``http`` also the endpoint,
``max_tokens``, ``temperature`` and ``json``. An interrupted run picks up
where it stopped, and each repeat is a fresh sample, not a copy of the first.

A suite whose projects divide into components, such as a repository with
vendored dependencies, is asked about one project per request and answers for
each component by name. The prompt then describes the layout and says which
component an algorithm belongs to. A component the answer leaves out holds
nothing, as the prompt asks. A dependency named without its directory or
without its version is taken as the one listed component that fits, and a
name that fits none or two makes the answer unreadable. ``read`` chooses what the model is shown: ``whole`` is
every file, and ``slice`` the files that ``scanners._slice`` picks with a
parser, which costs a tenth as much on a large repository and hides the rest
from the model. ``window`` is the most characters of source one request may
carry. A project beyond it fails the scan and is never cut short.

Options (``--set``): ``backend`` claude, codex or http, ``model``, ``effort``,
``batch`` projects per request, ``prompt`` briefed, plain or compact, ``jobs``
requests at once, ``cache`` a directory, ``claude`` and ``codex`` the
executables, and for a suite with components ``read`` whole or slice and
``window`` characters. For ``http`` only: ``url`` the base URL, required, ``key_env``
the name of an environment variable that holds the key, ``price_in`` and
``price_out`` US dollars per million input and output tokens, ``max_tokens``,
``temperature``, ``json`` true to ask for a JSON object, and ``timeout``
seconds per try. ``effort`` is sent as ``reasoning_effort``. The key is read
when a request is made and is written nowhere.
"""

import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cbom_bench import apps

from . import _slice

NAME = "LLM"
CLAIMS = (
    "Every algorithm the model lists for a project as present or as used, read from one JSON answer "
    "per batch of projects. The model sees the role definitions, the ids in scope and the sources."
)
ROLES = ("present", "uses")
ATTEMPTS = 3
TIMEOUT = 900
# An HTTP request is tried this often on a busy server, a server error or a timeout, with a pause
# that doubles from HTTP_PAUSE seconds up to HTTP_PAUSE_MOST.
HTTP_TRIES = 5
HTTP_PAUSE = 2.0
HTTP_PAUSE_MOST = 60.0
HTTP_OPTIONS = ("url", "key_env", "price_in", "price_out", "max_tokens", "temperature", "json", "timeout")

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

# The rules of SYSTEM in fewer words, and an answer that holds each id once.
COMPACT = """Crypto inventory scanner. For each project list algorithm ids in two disjoint lists.
used: invoked through a crypto library when the entry point runs once, with no arguments and an empty \
environment. Follow control and data flow across files, config, wrappers and names built at run time.
unused: named to a crypto library by project code but not used. Counts: calls in functions nobody \
calls, branches never taken, constructor references stored and never called.
Never list a name found only in a comment, in a string that never reaches a crypto library, in an \
identifier or file name, or in a project function that does no cryptography. Only what the code \
names: no primitive inside another that the code did not choose, no unreferenced import.
Ids, spelled exactly so: {vocabulary}. Modes ecb cbc ctr gcm are ids beside the cipher, hmac beside its hash, tdes is \
triple DES, ec is EC signing or key agreement on a NIST curve.
Reply with minified JSON only, no prose, reasoning or fence:
{{"<project>":{{"used":[],"unused":[]}}}}
Every project, both lists, even if empty."""

COMPACT_USER = """Entry point: {entry}

{projects}
Projects: {names}."""

PROMPTS = {"briefed": SYSTEM, "plain": PLAIN, "compact": COMPACT}

# The same roles for a repository, with the layout and the rule that places an algorithm in a component.
REPOSITORY = """You are a cryptography inventory scanner. You read one Python repository with vendored \
dependencies and report which cryptographic algorithms each of its components holds. You answer with \
JSON only.

Layout. {entry} is the entry point. deps.py assigns LOCKED, the dependency directories that the entry \
point puts on the import path. The component "app" is the files at the top of the repository and \
everything under app/. Every directory third_party/<name>-<version> is a component of its own. A \
dependency that LOCKED does not list cannot be imported, and none of its code runs.

For every component report two lists of algorithm ids.

"present": the algorithm is named to a cryptographic library by code of that component, whether or \
not that code ever runs. A call in a function nobody calls counts. A branch that is never taken \
counts. A reference to an algorithm's constructor that is stored and never called counts. Code of a \
dependency that is not locked counts.

"uses": the algorithm is actually invoked through a cryptographic library by code of that component \
when the entry point runs once, without arguments and with an empty environment. Follow the real \
control flow and data flow, across files and across components, through configuration, wrappers and \
names built at run time. "uses" is a subset of "present".

An algorithm belongs to the component whose file holds the call into the cryptographic library, \
wherever its name came from. A component that only hands a name or a value on to another component \
does not hold the algorithm. A component that refers to an algorithm's constructor and hands it on \
holds it as present, and the component that calls it uses it.

Neither list holds an algorithm that only appears in a comment, in a string that never reaches a \
cryptographic library, in the name of a variable, function, class or file, or in a function of the \
repository itself that merely carries an algorithm's name and does no cryptography.

List an algorithm only when the code names it. Do not add what a primitive uses inside, such as the \
hash inside a key derivation function that the code did not choose, and do not list an import that \
nothing refers to.

Ids in scope, use exactly these spellings: {vocabulary}.
Modes of operation (ecb, cbc, ctr, gcm) are ids of their own next to the cipher. hmac is an id next \
to its hash. tdes is triple DES. ec is elliptic-curve signing or key agreement over a NIST curve.

Answer with one JSON object and nothing else, no prose and no code fence:
{{"<component>": {{"present": ["id", ...], "uses": ["id", ...]}}, ...}}
Name a component exactly as the request lists it. Leave out every component that holds no algorithm."""

REPOSITORY_COMPACT = """Crypto inventory scanner for one Python repository with vendored dependencies. \
For each component list algorithm ids in two disjoint lists.
Layout: {entry} is the entry point. deps.py sets LOCKED, the dependency directories on the import path. \
Component "app" is the top-level files and app/. Each third_party/<name>-<version> is a component. A \
dependency not in LOCKED never runs.
used: invoked through a crypto library by that component's code when the entry point runs once, with no \
arguments and an empty environment. Follow control and data flow across files and components, config, \
wrappers and names built at run time.
unused: named to a crypto library by that component's code but not used. Counts: calls in functions \
nobody calls, branches never taken, constructor references stored and never called, code of a \
dependency that is not locked.
An id belongs to the component whose file holds the call into the crypto library, wherever its name \
came from. Passing a name or value on is not holding it. Handing on a constructor reference is unused \
there and used where it is called.
Never list a name found only in a comment, in a string that never reaches a crypto library, in an \
identifier or file name, or in a repository function that does no cryptography. Only what the code \
names: no primitive inside another that the code did not choose, no unreferenced import.
Ids, spelled exactly so: {vocabulary}. Modes ecb cbc ctr gcm are ids beside the cipher, hmac beside its hash, tdes is \
triple DES, ec is EC signing or key agreement on a NIST curve.
Reply with minified JSON only, no prose, reasoning or fence:
{{"<component>":{{"used":[],"unused":[]}}}}
Component names exactly as listed. Leave out a component that holds nothing."""

REPOSITORY_USER = """Components: {names}.
{shown}

{files}"""

REPOSITORIES = {"briefed": REPOSITORY, "compact": REPOSITORY_COMPACT}
READS = ("whole", "slice")
WINDOW = 600_000  # characters of source in one request, unless ``window`` says otherwise
# In a suite scanned one project at a time the harness may overlap ``jobs`` projects: the work is a wait.
CONCURRENT = True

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

USERS = {"briefed": USER, "plain": USER, "compact": COMPACT_USER}

_lock = threading.Lock()


def _text(value, name, pattern=r"[A-Za-z0-9._:/-]{1,80}"):
    if not re.fullmatch(pattern, str(value)):
        raise ValueError(f"invalid {name}")
    return str(value)


def _number(value, name, most):
    if not re.fullmatch(r"[1-9]\d{0,2}", str(value)) or int(value) > most:
        raise ValueError(f"{name} must be a whole number from 1 to {most}")
    return int(value)


def _real(value, name, low, high):
    """A finite number from low to high, from a plan's number or a --set string."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = math.nan
    if isinstance(value, bool) or not low <= number <= high:
        raise ValueError(f"{name} must be a number from {low:g} to {high:g}")
    return number


def _whole(value, name, high):
    if isinstance(value, bool) or not re.fullmatch(r"[1-9]\d{0,8}", str(value)) or int(value) > high:
        raise ValueError(f"{name} must be a whole number from 1 to {high}")
    return int(value)


def _flag(value, name):
    if value in (True, False):
        return bool(value)
    if str(value).lower() in ("true", "1", "yes"):
        return True
    if str(value).lower() in ("false", "0", "no"):
        return False
    raise ValueError(f"{name} must be true or false")


def _endpoint(url):
    """The base URL without a trailing slash. A credential has no place in it: options are recorded."""
    if not url:
        raise ValueError("the http backend needs url, the base URL of a chat-completions server")
    parts = urllib.parse.urlsplit(str(url))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("url must be an http or https URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("url takes no user, password, query or fragment; name the key's variable in key_env")
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def _http(model=None, url=None, key_env=None, price_in=None, price_out=None, max_tokens=None,
          temperature=None, timeout=TIMEOUT, **more):
    if not model:
        raise ValueError("the http backend needs model")
    if (price_in is None) != (price_out is None):
        raise ValueError("price_in and price_out go together")
    endpoint = _endpoint(url)
    parts = urllib.parse.urlsplit(endpoint)
    return {
        "url": endpoint,
        # What decides the answer: the server and path, not the scheme or a port alias of the same name.
        "endpoint": f"{parts.netloc.lower()}{parts.path}",
        "key_env": _text(key_env, "key_env", r"[A-Za-z_][A-Za-z0-9_]{0,63}") if key_env else None,
        "price_in": _real(price_in, "price_in", 0, 10000) if price_in is not None else None,
        "price_out": _real(price_out, "price_out", 0, 10000) if price_out is not None else None,
        "max_tokens": _whole(max_tokens, "max_tokens", 1000000) if max_tokens is not None else None,
        "temperature": _real(temperature, "temperature", 0, 2) if temperature is not None else None,
        "json": _flag(more.get("json", False), "json"),
        "timeout": _whole(timeout, "timeout", 3600),
    }


def _settings(backend="claude", model=None, effort=None, batch=8, jobs=4, prompt="briefed", **more):
    if backend not in BACKENDS:
        raise ValueError("backend must be claude, codex or http")
    if prompt not in PROMPTS:
        raise ValueError("prompt must be briefed, plain or compact")
    if more.get("read", "whole") not in READS:
        raise ValueError("read must be whole or slice")
    settings = {
        "read": more.get("read", "whole"),
        "window": _whole(more["window"], "window", 100_000_000) if "window" in more else WINDOW,
        "prompt": prompt,
        "backend": backend,
        "model": _text(model, "model") if model else None,
        "effort": _text(effort, "effort") if effort else None,
        "batch": _number(batch, "batch", 50),
        "jobs": _number(jobs, "jobs", 32),
        "executable": str(more.get(backend) or backend),
    }
    if backend == "http":
        settings["executable"] = None
        settings["http"] = _http(model=model, **{key: more[key] for key in HTTP_OPTIONS if key in more})
    elif any(key in more for key in HTTP_OPTIONS):
        raise ValueError(f"{', '.join(key for key in HTTP_OPTIONS if key in more)} only apply to backend http")
    return settings


def _digest(prompt):
    return hashlib.sha256((PROMPTS[prompt] + USERS[prompt]).encode()).hexdigest()


def _key(settings, system, prompt, repeat, attempt):
    """The cache key of one answer. The claude and codex keys keep the exact form they always had."""
    parts = [settings["backend"], settings["model"], settings["effort"], system, prompt, int(repeat), attempt]
    if settings["backend"] == "http":
        http = settings["http"]
        parts.append({key: http[key] for key in ("endpoint", "max_tokens", "temperature", "json")})
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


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
    if settings["backend"] == "http":
        http = settings["http"]
        found = {
            "version": "chat-completions",
            "endpoint": http["endpoint"],
            "max_tokens": http["max_tokens"] or "server default",
            "temperature": "server default" if http["temperature"] is None else http["temperature"],
            "json": http["json"],
        }
        if http["price_in"] is not None:
            found["price_usd_per_million"] = {"input": http["price_in"], "output": http["price_out"]}
    else:
        found = {"version": _version(settings["executable"])}
    for key in ("read", "window"):
        if key in options:
            found[key] = settings[key]
    return {
        "name": f"{NAME} {settings['backend']}",
        "version": found.pop("version"),
        "model": settings["model"] or "client default",
        "effort": settings["effort"] or "client default",
        "batch": settings["batch"],
        "briefing": settings["prompt"],
        "prompt": _digest(settings["prompt"]),
        **found,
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


def _event(line):
    try:
        event = json.loads(line)
    except ValueError:
        return {}
    return event if isinstance(event, dict) else {}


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
            # The client says why in its event stream. Its last lines on stderr can be an unrelated notice.
            said = [
                event.get("message") for event in map(_event, done.stdout.splitlines())
                if event.get("type") == "error" and isinstance(event.get("message"), str)
            ]
            raise RuntimeError(f"codex failed: {said[-1][:300] if said else (done.stderr or done.stdout)[-300:]}")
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


def _hidden(text, key):
    return text.replace(key, "[key]") if key else text


def ask_http(settings, system, prompt):
    """One chat-completions request, tried again on a busy server, a server error or a timeout."""
    http = settings["http"]
    body = {"model": settings["model"], "messages": [
        {"role": "system", "content": system}, {"role": "user", "content": prompt},
    ]}
    if http["max_tokens"] is not None:
        body["max_tokens"] = http["max_tokens"]
    if http["temperature"] is not None:
        body["temperature"] = http["temperature"]
    if http["json"]:
        body["response_format"] = {"type": "json_object"}
    if settings["effort"]:
        body["reasoning_effort"] = settings["effort"]
    headers = {"Content-Type": "application/json", "Accept-Encoding": "identity", "User-Agent": "cbom-bench"}
    key = None
    if http["key_env"]:
        key = os.environ.get(http["key_env"])
        if not key:
            raise RuntimeError(f"http failed: the environment variable {http['key_env']} holds no key")
        headers["Authorization"] = f"Bearer {key}"
    data = json.dumps(body).encode()
    retried = 0
    for attempt in range(1, HTTP_TRIES + 1):
        wait = min(HTTP_PAUSE_MOST, HTTP_PAUSE * 2 ** (attempt - 1))
        request = urllib.request.Request(http["url"] + "/chat/completions", data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=http["timeout"]) as answer:
                raw = answer.read()
            break
        except urllib.error.HTTPError as error:
            detail = _hidden(error.read()[:300].decode(errors="replace"), key)
            failure = f"HTTP {error.code}: {detail}"
            if error.code != 429 and error.code < 500:
                raise RuntimeError(f"http failed: {failure}") from None
            after = (error.headers.get("Retry-After") or "").strip()
            if re.fullmatch(r"\d{1,4}(\.\d+)?", after):
                wait = min(HTTP_PAUSE_MOST, float(after))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            reason = getattr(error, "reason", error)
            failure = f"no answer: {type(reason).__name__}"
        if attempt == HTTP_TRIES:
            raise RuntimeError(f"http failed after {HTTP_TRIES} tries: {failure}")
        retried += 1
        time.sleep(wait)
    try:
        reply = json.loads(raw)
        choice = reply["choices"][0]
        message = choice["message"]
        if not isinstance(message, dict):
            raise TypeError
    except (ValueError, KeyError, IndexError, TypeError):
        raise RuntimeError(f"http failed: not a chat-completions answer: {_hidden(raw[:300].decode(errors='replace'), key)}") from None
    if message.get("tool_calls") or message.get("function_call") or choice.get("finish_reason") in ("tool_calls", "function_call"):
        raise RuntimeError("http answer carried a tool call, so it does not come from the prompt alone")
    content = message.get("content")
    usage = reply.get("usage") if isinstance(reply.get("usage"), dict) else {}

    def count(*path):
        value = usage
        for step in path:
            value = value.get(step) if isinstance(value, dict) else None
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    found = {
        "model": reply.get("model") if isinstance(reply.get("model"), str) else None,
        "input_tokens": count("prompt_tokens"),
        "output_tokens": count("completion_tokens"),
        "finish": choice.get("finish_reason") if isinstance(choice.get("finish_reason"), str) else None,
        "retried": retried,
    }
    # Names that do not end in "tokens": both are already inside the two counts above.
    for name, path in (("cached_input", ("prompt_tokens_details", "cached_tokens")),
                       ("reasoning_output", ("completion_tokens_details", "reasoning_tokens"))):
        if count(*path) is not None:
            found[name] = count(*path)
    # An answer with no text is an unreadable answer: it is asked again and then fails the scan.
    return _hidden(content if isinstance(content, str) else "", key), found


def priced(settings, usage):
    """The usage of one request, with its cost when the plan gives prices and the server gave counts."""
    if settings["backend"] != "http":
        return usage
    http = settings["http"]
    usage = {key: value for key, value in (usage or {}).items() if key != "cost_usd"}
    counts = usage.get("input_tokens"), usage.get("output_tokens")
    if http["price_in"] is not None and all(isinstance(value, int) for value in counts):
        usage["cost_usd"] = round((counts[0] * http["price_in"] + counts[1] * http["price_out"]) / 1e6, 8)
    return usage


BACKENDS = {"claude": ask_claude, "codex": ask_codex, "http": ask_http}


def _component(written, names):
    """The listed component a model's wording means, or the wording itself when that is not one component.

    A model often shortens ``third_party/tool-1.2`` to ``tool-1.2`` or to ``tool``. Either is taken when
    exactly one listed component ends in it or carries that package name.
    """
    written = written.strip().strip("/")
    if written in names:
        return written
    last = {name: name.rpartition("/")[2] for name in names}
    for short in (last, {name: tail.rpartition("-")[0] for name, tail in last.items() if "-" in tail}):
        meant = [name for name, tail in short.items() if tail == written]
        if len(meant) == 1:
            return meant[0]
    return written


def parse(text, names, vocabulary, roles, compact=False, sparse=False):
    """The model's claims for exactly the projects asked about, or None.

    A ``compact`` answer lists ``used`` and ``unused`` ids. ``present`` is both lists and ``uses`` the first.
    A ``sparse`` answer may leave a name out, which then holds nothing, and may add none.
    """
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        return None
    try:
        reply = json.loads(text[start : end + 1])
    except ValueError:
        return None
    if not isinstance(reply, dict):
        return None
    if sparse:
        meant = {_component(str(name), names): row for name, row in reply.items()}
        # Two wordings for one component are two answers, and nobody can say which counts.
        if len(meant) != len(reply) or not set(meant) <= set(names):
            return None
        reply = meant
        silent = {"used": [], "unused": []} if compact else {role: [] for role in roles}
        reply = {name: reply.get(name, silent) for name in names}
    elif not set(names) <= set(reply):
        return None
    rows, dropped = {}, 0

    def known(listed):
        nonlocal dropped
        if not isinstance(listed, list) or not all(isinstance(item, str) for item in listed):
            return None
        found = set()
        for item in listed:
            ids = {item} & set(vocabulary) or apps.named(item) & set(vocabulary)
            dropped += not ids
            found |= ids
        return found

    for name in names:
        row = reply[name]
        if not isinstance(row, dict):
            return None
        rows[name] = {}
        if compact:
            used, unused = known(row.get("used")), known(row.get("unused"))
            if used is None or unused is None:
                return None
            sets = {"present": used | unused, "uses": used}
        else:
            sets = {}
            for role in roles:
                sets[role] = known(row.get(role))
                if sets[role] is None:
                    return None
        for role in roles:
            rows[name][role] = sorted(sets[role])
    return rows, dropped


def adapter(output, vocabulary=None, roles=ROLES, extensions=(".py",), entry="app.py", repeat=1, cache=None,
            split=None, **options):
    settings = _settings(**options)
    if split is not None and settings["prompt"] not in REPOSITORIES:
        raise ValueError(f"a suite with components takes the prompt {' or '.join(REPOSITORIES)}")
    if split is None and any(key in options for key in ("read", "window")):
        raise ValueError("read and window only apply to a suite with components")
    if vocabulary is None or "present" not in roles:
        raise ValueError(f"{NAME} answers for projects and needs a project suite")
    output = Path(output)
    store = Path(cache) if cache else output / "cache"
    store.mkdir(parents=True, exist_ok=True)
    system = PROMPTS[settings["prompt"]].format(vocabulary=", ".join(vocabulary))
    template = USERS[settings["prompt"]]
    compact = settings["prompt"] == "compact"
    ask = BACKENDS[settings["backend"]]

    def request(batch):
        names = [name for name, _ in batch]
        blocks = []
        for name, files in batch:
            blocks.append(f"===== project {name} =====\n")
            for path, text in files.items():
                blocks.append(f"----- {name}/{path} -----\n{text.rstrip()}\n\n")
        prompt = template.format(
            entry=entry, projects="".join(blocks), count=len(names), names=", ".join(names)
        )
        return answered(system, prompt, names, names)

    def repository(project, files):
        """One request about one project, answered for each of its components."""
        parts = sorted(key.partition("/")[2] for key in split({f"{project}/{path}": None for path in files}))
        sent = sorted(_slice.keep(files, vocabulary, entry)) if settings["read"] == "slice" else sorted(files)
        size = sum(len(files[path]) for path in sent)
        with _lock, (output / "shown.jsonl").open("a") as log:
            log.write(json.dumps({
                "project": project, "read": settings["read"], "files": len(files), "sent": len(sent),
                "characters": size, "paths": sent if len(sent) < len(files) else None,
            }) + "\n")
        if size > settings["window"]:
            raise ValueError(f"{project} needs {size} characters of source and the window is {settings['window']}")
        shown = (
            f"All {len(files)} files follow." if len(sent) == len(files)
            else f"{len(sent)} of {len(files)} files follow. The others name no algorithm and no cryptographic library."
        )
        prompt = REPOSITORY_USER.format(
            names=", ".join(parts), shown=shown,
            files="".join(f"----- {path} -----\n{files[path].rstrip()}\n\n" for path in sent),
        )
        brief = REPOSITORIES[settings["prompt"]].format(vocabulary=", ".join(vocabulary), entry=entry)
        return {f"{project}/{part}": row for part, row in answered(brief, prompt, [project], parts, True).items()}

    def answered(system, prompt, asked, names, sparse=False):
        """A readable answer to one prompt for ``names``, from the cache or the model, or an error."""
        unreadable = []
        for attempt in range(1, ATTEMPTS + 1):
            key = _key(settings, system, prompt, repeat, attempt)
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
            parsed = parse(saved["answer"], names, vocabulary, roles, compact, sparse)
            with _lock, (output / "requests.jsonl").open("a") as log:
                log.write(json.dumps({
                    "key": key, "projects": asked, "attempt": attempt, "cached": cached,
                    "readable": parsed is not None, "dropped": parsed[1] if parsed else None,
                    "usage": priced(settings, saved["usage"]), "seconds": saved["seconds"],
                }) + "\n")
            if parsed is not None:
                return parsed[0]
            # Kept beside the log: the cache forgets an answer nobody could read.
            (output / "unreadable").mkdir(exist_ok=True)
            (output / "unreadable" / f"{key}.txt").write_text(saved["answer"])
            unreadable.append(file)
        # A later run must be able to try this batch again.
        for file in unreadable:
            file.unlink(missing_ok=True)
        raise ValueError(f"no readable answer for {', '.join(asked)}")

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
        if split is not None:
            return components(ordered)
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

    def components(ordered):
        with ThreadPoolExecutor(max_workers=settings["jobs"]) as executor:
            futures = [executor.submit(repository, project, files) for project, files in ordered]
            try:
                answers = [future.result() for future in futures]
            except BaseException:
                for future in futures:
                    future.cancel()
                raise
        rows, empty = {}, {role: [] for role in roles}
        for (project, files), answer in zip(ordered, answers):
            cases = split({f"{project}/{path}": None for path in files})
            for case, row in answer.items():
                # A component's answer rides on its first file. The benchmark folds files by component.
                first = True
                for inside in cases[case]:
                    rows[f"{project}/{inside}"] = row if first else dict(empty)
                    first = False
        return rows

    return scan


def _rank(ordered, share):
    """The nearest-rank percentile of a sorted list."""
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def reported(output):
    """Requests, tokens and seconds, as the clients reported them.

    ``seconds`` is the model time of every request, read again from the cache
    for one that was saved; ``seconds_median`` and ``seconds_p95`` are taken
    over the same requests. ``cost_usd`` is there only when a request had a
    cost, and ``unpriced`` then counts the requests that had none.
    """
    totals = {"requests": 0, "cached": 0, "unreadable": 0, "dropped_words": 0, "seconds": 0.0}
    tokens, times, unpriced = {}, [], 0
    file = Path(output) / "requests.jsonl"
    for line in file.read_text().splitlines() if file.is_file() else ():
        row = json.loads(line)
        totals["requests"] += 1
        totals["cached"] += row["cached"]
        totals["unreadable"] += not row["readable"]
        totals["dropped_words"] += row["dropped"] or 0
        totals["seconds"] += row["seconds"] or 0
        if isinstance(row["seconds"], (int, float)):
            times.append(row["seconds"])
        cost = (row["usage"] or {}).get("cost_usd")
        unpriced += not isinstance(cost, (int, float)) or isinstance(cost, bool)
        for key, value in (row["usage"] or {}).items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                tokens[key] = tokens.get(key, 0) + value
    totals["seconds"] = round(totals["seconds"], 1)
    if times:
        times.sort()
        totals["seconds_median"] = round(statistics.median(times), 2)
        totals["seconds_p95"] = round(_rank(times, 0.95), 2)
    if "cost_usd" in tokens and unpriced:
        tokens["unpriced"] = unpriced
    return {**totals, **tokens}
