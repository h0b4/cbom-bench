"""Run every backend locally with a scripted answer: the two clients as scripts, HTTP as a stub server."""

import hashlib
import json
import os
import re
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from cbom_bench import campaign
from cbom_bench.adapters import scan
from cbom_bench.score import score
from cbom_bench.suites import pyapps
from cbom_bench.workflow import hints
from scanners import llm

CLIENT = r'''#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

if "--version" in sys.argv:
    print("test client 1.0")
    sys.exit()

home = Path(__file__).parent
mode = (home / "mode").read_text()
prompt = sys.stdin.read()
parts = re.split(r"^===== project (\w+) =====$", prompt, flags=re.M)
projects = dict(zip(parts[1::2], parts[2::2]))
assert projects and "manifest.json" not in prompt
log = home / "calls"
with log.open("a") as file:
    print(json.dumps(list(projects)), file=file)
count = len(log.read_text().splitlines())
(home / "last").write_text(prompt)
if mode == "limit" or (mode == "stop" and count > 2):
    sys.exit("usage limit reached")

rows = {}
for name, source in projects.items():
    # The first two pairs both use MD5. Only the second also exchanges keys.
    ids = ["md5", "x25519"] if "X25519PrivateKey" in source else ["md5"]
    rows[name] = {"present": ids, "uses": ids}
    if mode == "spellings":
        rows[name] = {"present": ["SHA-256", "3DES", "HMAC-SHA1", "banana"], "uses": ["SHA-256"]}
if mode == "missing":
    rows.pop(name)
answer = json.dumps(rows)
if mode == "once" and count == 1:
    answer = "{broken}"
elif mode == "prose":
    answer = "Here is the result:\n" + answer + "\nDone."
elif mode == "fence":
    answer = "```json\n" + answer + "\n```"
if sys.argv[1] == "exec":
    assert "--json" in sys.argv and sys.argv.count("--disable") >= 2 and "shell_tool" in sys.argv
    Path(sys.argv[sys.argv.index("-o") + 1]).write_text(answer)
    print(json.dumps({"type": "thread.started"}))
    if mode == "tool":
        print(json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "ls /"}}))
    print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": answer}}))
    print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1000, "cached_input_tokens": 200, "output_tokens": 34}}))
else:
    print(json.dumps({"result": answer, "usage": {"input_tokens": 10, "cache_read_input_tokens": 2,
                      "cache_creation_input_tokens": 3, "output_tokens": 5},
                      "modelUsage": {"test": {}}, "total_cost_usd": 0.25, "is_error": False}))
'''


class LanguageModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        campaign.freeze(tmp.name, {"id": pyapps.ID, "seed": 42, "limit": 4})
        cls.root = Path(tmp.name) / "suites" / pyapps.ID
        cls.sources = cls.root / "sources"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.client = self.work / "client"
        self.client.write_text(CLIENT)
        self.client.chmod(0o755)
        self.cache = self.work / "cache"

    def calls(self):
        return [json.loads(line) for line in (self.work / "calls").read_text().splitlines()]

    def invoke(self, mode="normal", backend="claude", **options):
        (self.work / "mode").write_text(mode)
        self.output = Path(tempfile.mkdtemp(dir=self.work))
        settings = {**hints(pyapps.ID), backend: self.client, "jobs": 1, **options}
        adapter = llm.adapter(self.output, backend=backend, cache=self.cache, **settings)
        return scan(self.sources, adapter, pyapps.ID)

    def test_batches_fold_into_scored_projects(self):
        claims = self.invoke(batch=2, jobs=2)
        self.assertEqual(claims["roles"], ["present", "uses"])
        self.assertCountEqual([name for batch in self.calls() for name in batch], claims["files"])
        self.assertEqual([len(batch) for batch in self.calls()], [2, 2])
        metrics = score(self.root, claims)
        self.assertEqual((metrics["exact_files"], metrics["pairs_correct"]), (4, 2))
        usage = llm.reported(self.output)
        self.assertEqual((usage["requests"], usage["cached"], usage["unreadable"]), (2, 0, 0))
        self.assertEqual((usage["input_tokens"], usage["output_tokens"], usage["cost_usd"]), (30, 10, 0.5))

    def test_prose_and_fenced_json(self):
        for backend, mode in (("claude", "prose"), ("codex", "fence")):
            with self.subTest(backend=backend):
                claims = self.invoke(mode, backend)
                self.assertEqual(score(self.root, claims)["exact_files"], 4)
                self.assertEqual(llm.reported(self.output)["cached"], 0)
        usage = llm.reported(self.output)
        self.assertEqual((usage["input_tokens"], usage["output_tokens"], usage["cached_input"]), (1000, 34, 200))

    def test_codex_answer_with_a_tool_call_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "codex used a tool .command_execution."):
            self.invoke("tool", "codex")
        self.assertEqual(list(self.cache.rglob("*.json")), [])
        self.assertEqual(score(self.root, self.invoke("normal", "codex"))["exact_files"], 4)

    def test_plain_prompt_tells_the_roles_and_not_the_traps(self):
        briefed = self.invoke(batch=1)
        told = (self.work / "last").read_text()
        self.assertEqual(self.invoke(batch=1, prompt="plain"), briefed)
        self.assertEqual(len(self.calls()), 8)
        self.assertEqual([len(batch) for batch in self.calls()], [1] * 8)
        self.assertIn("comment", llm.SYSTEM)
        for word in ("comment", "nobody calls", "never called", "look", "run time", "string"):
            self.assertNotIn(word, llm.PLAIN)
        for word in ('"present"', '"uses"', "{vocabulary}", "entry point"):
            self.assertIn(word, llm.PLAIN)
        plain = llm.identity(backend="claude", prompt="plain", claude=self.client)
        self.assertEqual(plain["briefing"], "plain")
        self.assertNotEqual(plain["prompt"], llm.identity(backend="claude", claude=self.client)["prompt"])
        self.assertIn("project", told)

    def test_spellings_and_dropped_words(self):
        claims = self.invoke("spellings")
        for row in claims["files"].values():
            self.assertEqual(row["present"], ["hmac", "sha1", "sha256", "tdes"])
            self.assertEqual(row["uses"], ["sha256"])
        self.assertEqual(llm.reported(self.output)["dropped_words"], 4)

    def test_unreadable_once(self):
        claims = self.invoke("once")
        self.assertEqual(score(self.root, claims)["exact_files"], 4)
        usage = llm.reported(self.output)
        self.assertEqual((usage["requests"], usage["unreadable"]), (2, 1))
        self.assertEqual(self.invoke(), claims)
        self.assertEqual(len(self.calls()), 2)

    def test_incomplete_answers_fail_and_can_be_retried(self):
        with self.assertRaisesRegex(ValueError, "no readable answer"):
            self.invoke("missing")
        self.assertEqual(len(self.calls()), 3)
        self.assertEqual(llm.reported(self.output)["unreadable"], 3)
        self.assertEqual(score(self.root, self.invoke())["exact_files"], 4)

    def test_client_failures_are_never_answers(self):
        for backend in ("claude", "codex"):
            with self.subTest(backend=backend), self.assertRaisesRegex(RuntimeError, "usage limit"):
                self.invoke("limit", backend)
        self.assertEqual(list(self.cache.rglob("*.json")), [])
        self.assertEqual(len(self.calls()), 2)

    def test_cache_separates_settings_and_repeats(self):
        first = self.invoke(batch=2)
        self.assertEqual(self.invoke(batch=2, jobs=2), first)
        self.assertEqual(len(self.calls()), 2)
        self.assertEqual(llm.reported(self.output)["cached"], 2)
        for change in ({"repeat": 2}, {"backend": "codex"}, {"model": "small"}, {"effort": "high"},
                       {"entry": "other.py"}, {"vocabulary": tuple(reversed(pyapps.VOCABULARY))}):
            with self.subTest(change=change):
                before = len(self.calls())
                self.assertEqual(self.invoke(batch=2, **change), first)
                self.assertEqual(len(self.calls()), before + 2)

    def test_resume_skips_finished_batches(self):
        with self.assertRaisesRegex(RuntimeError, "usage limit"):
            self.invoke("stop", batch=1)
        before = self.calls()
        claims = self.invoke(batch=1)
        self.assertEqual(llm.reported(self.output)["cached"], 2)
        self.assertEqual(self.calls()[len(before):], [[name] for name in sorted(claims["files"])[2:]])
        self.assertEqual(score(self.root, claims)["exact_files"], 4)

    def test_option_validation(self):
        for key, value in (("backend", "other"), ("batch", "0"), ("batch", 51),
                           ("jobs", "1.5"), ("jobs", 33), ("model", "two words"), ("prompt", "other")):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, key):
                llm.adapter(self.work, vocabulary=pyapps.VOCABULARY, **{key: value})
        with self.assertRaisesRegex(ValueError, "project suite"):
            llm.adapter(self.work, **hints("python-hash-v1"))

    def test_identity(self):
        for backend in ("claude", "codex"):
            info = llm.identity(backend=backend, model="test", cache=self.cache, **{backend: self.client})
            self.assertIn(backend, info["name"])
            self.assertEqual((info["model"], info["version"]), ("test", "test client 1.0"))
            self.assertEqual(info["prompt"], hashlib.sha256((llm.SYSTEM + llm.USER).encode()).hexdigest())
            self.assertNotIn(str(self.work), json.dumps(info))

    def test_written_key_has_the_old_form(self):
        self.invoke(batch=4)
        system = llm.SYSTEM.format(vocabulary=", ".join(pyapps.VOCABULARY))
        prompt = (self.work / "last").read_text()
        key = hashlib.sha256(json.dumps(["claude", None, None, system, prompt, 1, 1]).encode()).hexdigest()
        row = json.loads((self.output / "requests.jsonl").read_text())
        self.assertEqual(row["key"], key)
        self.assertTrue((self.cache / key[:2] / f"{key}.json").is_file())


KEY = "sk-test-0123456789abcdef"


class Stub:
    """A chat-completions server on 127.0.0.1 that answers from a script, then with ``default``."""

    def __init__(self):
        self.script, self.default, self.seen = [], "ok", []
        self.lock = threading.Lock()
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with stub.lock:
                    stub.seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
                    action = stub.script.pop(0) if stub.script else stub.default
                status, document, headers = stub.answer(action, body)
                data = json.dumps(document).encode()
                if action == "slow":
                    time.sleep(1.5)
                try:
                    self.send_response(status)
                    for name, value in {"Content-Type": "application/json", **headers}.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def answer(self, action, body):
        if action == "429":
            return 429, {"error": "slow down"}, {"Retry-After": "0"}
        if action == "500":
            return 500, {"error": "broken"}, {}
        if action == "401":
            return 401, {"error": f"bad key {KEY}"}, {}
        system, prompt = (message["content"] for message in body["messages"])
        parts = re.split(r"^===== project (\w+) =====$", prompt, flags=re.M)
        compact = '"used"' in system
        rows = {}
        for name, source in zip(parts[1::2], parts[2::2]):
            ids = ["md5", "x25519"] if "X25519PrivateKey" in source else ["md5"]
            rows[name] = {"used": ids, "unused": []} if compact else {"present": ids, "uses": ids}
        message = {"role": "assistant", "content": "{broken}" if action == "broken" else json.dumps(rows)}
        if action == "tool":
            message["tool_calls"] = [{"id": "1", "type": "function", "function": {"name": "ls", "arguments": "{}"}}]
        usage = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                 "completion_tokens_details": {"reasoning_tokens": 5}}
        return 200, {"model": body["model"], "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                     "usage": usage}, {}


class HTTPBackend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        campaign.freeze(tmp.name, {"id": pyapps.ID, "seed": 42, "limit": 4})
        cls.root = Path(tmp.name) / "suites" / pyapps.ID
        cls.sources = cls.root / "sources"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.cache = self.work / "cache"
        self.stub = Stub()
        self.addCleanup(self.stub.close)
        pause = mock.patch.object(llm, "HTTP_PAUSE", 0)
        pause.start()
        self.addCleanup(pause.stop)

    def options(self, **options):
        return {"backend": "http", "url": self.stub.url + "/v1/", "model": "tiny", **options}

    def invoke(self, *script, default="ok", **options):
        self.stub.script, self.stub.default = list(script), default
        self.output = Path(tempfile.mkdtemp(dir=self.work))
        settings = {**hints(pyapps.ID), "jobs": 1, "batch": 2, **self.options(**options)}
        return scan(self.sources, llm.adapter(self.output, cache=self.cache, **settings), pyapps.ID)

    def written(self):
        return b"".join(path.read_bytes() for path in self.work.rglob("*") if path.is_file())

    def test_normal_answer(self):
        claims = self.invoke()
        self.assertEqual(score(self.root, claims)["exact_files"], 4)
        self.assertEqual(len(self.stub.seen), 2)
        request = self.stub.seen[0]
        self.assertEqual(request["path"], "/v1/chat/completions")
        self.assertEqual(request["body"]["model"], "tiny")
        self.assertEqual([message["role"] for message in request["body"]["messages"]], ["system", "user"])
        self.assertEqual(set(request["body"]), {"model", "messages"})
        self.assertNotIn("Authorization", request["headers"])
        usage = llm.reported(self.output)
        self.assertEqual((usage["requests"], usage["cached"], usage["unreadable"], usage["retried"]), (2, 0, 0, 0))
        self.assertEqual((usage["input_tokens"], usage["output_tokens"], usage["reasoning_output"]), (200, 40, 10))
        self.assertNotIn("cost_usd", usage)
        self.assertLessEqual(usage["seconds_median"], usage["seconds_p95"])
        rows = [json.loads(line) for line in (self.output / "requests.jsonl").read_text().splitlines()]
        self.assertEqual(rows[0]["usage"]["model"], "tiny")

    def test_cost_from_prices(self):
        self.invoke(price_in="1.5", price_out=4)
        usage = llm.reported(self.output)
        self.assertAlmostEqual(usage["cost_usd"], 2 * (100 * 1.5 + 20 * 4) / 1e6)
        self.assertNotIn("unpriced", usage)
        # A price is a reporting setting: the saved answers serve another price, which costs them anew.
        self.invoke(price_in=0, price_out=0)
        self.assertEqual(len(self.stub.seen), 2)
        self.assertEqual(llm.reported(self.output)["cost_usd"], 0)
        info = llm.identity(**self.options(price_in=1.5, price_out=4))
        self.assertEqual(info["price_usd_per_million"], {"input": 1.5, "output": 4.0})

    def test_key_is_sent_and_written_nowhere(self):
        with mock.patch.dict(os.environ, {"CBOM_TEST_KEY": KEY}):
            claims = self.invoke(key_env="CBOM_TEST_KEY")
            info = llm.identity(**self.options(key_env="CBOM_TEST_KEY"))
            with self.assertRaises(RuntimeError) as refused:
                self.invoke("401", key_env="CBOM_TEST_KEY", model="other")
        self.assertEqual(score(self.root, claims)["exact_files"], 4)
        self.assertEqual(self.stub.seen[0]["headers"]["Authorization"], f"Bearer {KEY}")
        self.assertIn("HTTP 401", str(refused.exception))
        self.assertNotIn(KEY, str(refused.exception))
        self.assertNotIn(KEY, json.dumps(info))
        self.assertNotIn(KEY.encode(), self.written())
        with mock.patch.dict(os.environ, {"CBOM_TEST_KEY": ""}), self.assertRaisesRegex(RuntimeError, "CBOM_TEST_KEY holds no key"):
            self.invoke(key_env="CBOM_TEST_KEY", model="third")

    def test_retry_after_busy_then_success(self):
        claims = self.invoke("429")
        self.assertEqual(score(self.root, claims)["exact_files"], 4)
        self.assertEqual(len(self.stub.seen), 3)
        usage = llm.reported(self.output)
        self.assertEqual((usage["requests"], usage["retried"]), (2, 1))

    def test_timeout_is_tried_again(self):
        claims = self.invoke("slow", timeout=1)
        self.assertEqual(score(self.root, claims)["exact_files"], 4)
        self.assertEqual(llm.reported(self.output)["retried"], 1)

    def test_repeated_server_errors_fail_the_scan(self):
        with self.assertRaisesRegex(RuntimeError, f"after {llm.HTTP_TRIES} tries: HTTP 500"):
            self.invoke(default="500", batch=4)
        self.assertEqual(len(self.stub.seen), llm.HTTP_TRIES)
        self.assertEqual(list(self.cache.rglob("*.json")), [])
        self.assertEqual(llm.reported(self.output)["requests"], 0)

    def test_tool_call_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "tool call"):
            self.invoke(default="tool")
        self.assertEqual(list(self.cache.rglob("*.json")), [])
        self.assertEqual(llm.reported(self.output)["requests"], 0)

    def test_unreadable_answer_is_asked_again_then_fails(self):
        with self.assertRaisesRegex(ValueError, "no readable answer"):
            self.invoke(default="broken", batch=4)
        self.assertEqual(len(self.stub.seen), llm.ATTEMPTS)
        self.assertEqual(llm.reported(self.output)["unreadable"], llm.ATTEMPTS)
        self.assertEqual(list(self.cache.rglob("*.json")), [])
        self.assertEqual(score(self.root, self.invoke("broken", batch=4))["exact_files"], 4)

    def test_options_are_sent_only_when_set(self):
        self.invoke(json="true", temperature="0", max_tokens=300, effort="low")
        body = self.stub.seen[-1]["body"]
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual((body["temperature"], body["max_tokens"], body["reasoning_effort"]), (0, 300, "low"))
        self.invoke(json=False, model="other")
        self.assertEqual(set(self.stub.seen[-1]["body"]), {"model", "messages"})

    def test_compact_prompt(self):
        claims = self.invoke(prompt="compact")
        self.assertEqual(score(self.root, claims)["exact_files"], 4)
        system, prompt = (message["content"] for message in self.stub.seen[0]["body"]["messages"])
        self.assertIn('"used"', system)
        self.assertNotIn("{", system.split("Reply")[0])
        self.assertTrue(prompt.startswith("Entry point: app.py\n"))
        self.assertLess(len(llm.COMPACT), len(llm.SYSTEM) * 0.65)
        vocabulary, roles = pyapps.VOCABULARY, ("present", "uses")
        rows, dropped = llm.parse('{"a": {"used": ["SHA-256"], "unused": ["md5", "banana"]}}', ["a"], vocabulary, roles, True)
        self.assertEqual((rows, dropped), ({"a": {"present": ["md5", "sha256"], "uses": ["sha256"]}}, 1))
        for answer in ('{"a": {"present": [], "uses": []}}', '{"a": {"used": []}}', '{"a": {"used": "md5", "unused": []}}',
                       '{"b": {"used": [], "unused": []}}', '{"a": [["md5"], []]}'):
            with self.subTest(answer=answer):
                self.assertIsNone(llm.parse(answer, ["a"], vocabulary, roles, True))
        info = llm.identity(**self.options(prompt="compact"))
        self.assertEqual(info["prompt"], hashlib.sha256((llm.COMPACT + llm.COMPACT_USER).encode()).hexdigest())

    def test_cache_is_reused_and_separates_settings(self):
        first = self.invoke()
        self.assertEqual(self.invoke(), first)
        self.assertEqual(len(self.stub.seen), 2)
        self.assertEqual(llm.reported(self.output)["cached"], 2)
        for change in ({"url": self.stub.url + "/v2"}, {"max_tokens": 500}, {"temperature": 0},
                       {"json": True}, {"model": "other"}, {"prompt": "compact"}, {"repeat": 2}):
            with self.subTest(change=change):
                before = len(self.stub.seen)
                self.assertEqual(self.invoke(**change), first)
                self.assertEqual(len(self.stub.seen), before + 2)
                if "repeat" not in change:
                    self.assertNotEqual(llm.identity(**self.options(**change)), llm.identity(**self.options()))

    def test_identity_and_validation(self):
        info = llm.identity(**self.options(json="yes", max_tokens="64"))
        self.assertEqual((info["name"], info["version"], info["model"]), ("LLM http", "chat-completions", "tiny"))
        port = self.stub.server.server_address[1]
        self.assertEqual((info["endpoint"], info["json"], info["max_tokens"]), (f"127.0.0.1:{port}/v1", True, 64))
        self.assertEqual(info["temperature"], "server default")
        for options, word in (({"url": None}, "url"), ({"url": "ftp://host"}, "url"), ({"url": "http://u:p@host"}, "url"),
                              ({"url": "http://host/v1?key=1"}, "url"), ({"model": None}, "model"),
                              ({"key_env": "A-B"}, "key_env"), ({"price_in": 1}, "price_out"),
                              ({"price_in": "x", "price_out": 1}, "price_in"), ({"temperature": 3}, "temperature"),
                              ({"max_tokens": 0}, "max_tokens"), ({"json": "maybe"}, "json"), ({"timeout": 0}, "timeout")):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, word):
                llm.adapter(self.work, vocabulary=pyapps.VOCABULARY, **self.options(**options))
        with self.assertRaisesRegex(ValueError, "url only apply to backend http"):
            llm.adapter(self.work, vocabulary=pyapps.VOCABULARY, backend="claude", url=self.stub.url)


class Pinned(unittest.TestCase):
    """Cached answers depend on these bytes. A change here throws away every saved answer."""

    def test_old_prompts_and_cache_keys_never_change(self):
        digests = {name: hashlib.sha256(text.encode()).hexdigest()
                   for name, text in (("briefed", llm.SYSTEM), ("plain", llm.PLAIN), ("user", llm.USER))}
        self.assertEqual(digests, {
            "briefed": "5ee1f1438bf019e352fa8a7172279b9c1b6ed80fcf48a32c4b92ea1e26f8fc94",
            "plain": "25a2b0fc3d794bfd095674aa85e3cccf1d0e4200452187f72f5a0298e9e6a6dc",
            "user": "994de1442342937331f1323f16070755eac6a2526a0d4fddb7e0f64028a21ee6",
        })
        self.assertIs(llm.PROMPTS["briefed"], llm.SYSTEM)
        self.assertIs(llm.PROMPTS["plain"], llm.PLAIN)
        self.assertIs(llm.USERS["briefed"], llm.USER)
        self.assertIs(llm.USERS["plain"], llm.USER)
        self.assertEqual(llm._digest("briefed"), "c434ee2a81c4fdf27d0997b08794ebe985e6327bfc16a19d16e1f294c2f92aa5")
        self.assertEqual(llm._digest("plain"), "a9df18ba82f45b31714871b160bf90fe9615a7744561b26830ac48010a297549")
        claude = llm._settings(backend="claude")
        codex = llm._settings(backend="codex", model="m", effort="high")
        self.assertEqual(llm._key(claude, "SYSTEM", "PROMPT", 1, 1),
                         "6fcc97186bdd8ac026539b10ef4ea22445c0f7e17405d4944125ed841e026845")
        self.assertEqual(llm._key(codex, "SYSTEM", "PROMPT", "2", 3),
                         "887f3582dd40c8907226733613914784153ff0d4b830cefed4275fb5843b9285")

