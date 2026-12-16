"""Run both client protocols locally with a scripted answer."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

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
