import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from scanners import hoba
from scanners._forward import Forwarder

KEY = "example-only-key"

# A stand-in for the hoba command: it asks the endpoint it was given which
# models it serves and one question about each file, then writes a report.
TOOL = r'''#!/usr/bin/env python3
import json, sys, urllib.error, urllib.request
from pathlib import Path
args = sys.argv[1:]
if args == ["--version"]:
    print("hoba-sec 0.0.0"); raise SystemExit
url, out, root = args[args.index("--clef-url") + 1], Path(args[args.index("-o") + 1]), Path(args[-1])
model = args[args.index("--model") + 1]
try:
    served = [m["id"] for m in json.load(urllib.request.urlopen(url + "/v1/models"))["data"]]
except urllib.error.HTTPError:
    raise SystemExit(3)
assert model in served, served
files, tokens = sorted(p.relative_to(root).as_posix() for p in root.rglob("*.py")), 0
for name in files:
    body = json.dumps({"model": model, "state": (root / name).read_text(), "questions": {}}).encode()
    request = urllib.request.Request(url + "/v1/systemone", data=body, headers={"Content-Type": "application/json"})
    tokens += json.load(urllib.request.urlopen(request))["usage"]["input_tokens"]
out.mkdir(parents=True, exist_ok=True)
(out / "findings.json").write_text(json.dumps({
    "tool": "hoba-sec", "tool_version": "0.0.0", "config": {"clef_url": url},
    "stats": {"files_scanned": len(files), "files_skipped": {}, "chunks_failed": 0, "requests": len(files), "input_tokens": tokens, "wall_s": 0.25},
    "files": [{"file": name} for name in files],
    "occurrences": [{"file": files[0], "tag": "sha2", "detail": {"algorithm": "SHA-384"}}],
}))
'''


class Service:
    """A model service that wants a key, lists models its own way and is busy now and then."""

    def __init__(self, busy=0):
        self.seen, self.busy = [], busy
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, document, **headers):
                data = json.dumps(document).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.end_headers()
                self.wfile.write(data)

            def handle_one(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                service.seen.append((self.command, self.path, self.headers.get("Authorization"), self.headers.get("User-Agent")))
                if self.headers.get("Authorization") != f"Bearer {KEY}":
                    return self.answer(403, {"detail": "no key"})
                if self.path == "/v1/models":
                    return self.answer(200, {"models": [{"name": "model-latest"}]})
                if service.busy:
                    service.busy -= 1
                    return self.answer(429, {"detail": "slow down"}, Retry_After="0")
                state = json.loads(body)["state"]
                if state == "too long":
                    return self.answer(400, {"detail": {"error_type": "max_tokens_exceeded"}})
                self.answer(200, {"model": "model-1.0", "answers": {}, "usage": {"input_tokens": len(state), "output_tokens": 0}})

            do_GET = do_POST = handle_one

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def post(url, state):
    body = json.dumps({"model": "model-latest", "state": state, "questions": {}}).encode()
    request = urllib.request.Request(url + "/v1/systemone", data=body, headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(request))


class Forwarding(unittest.TestCase):
    def test_adds_the_key_and_gives_both_model_lists(self):
        with Service() as service, Forwarder(service.url, KEY) as door:
            self.assertTrue(door.url.startswith("http://127.0.0.1:"))
            listed = json.load(urllib.request.urlopen(door.url + "/v1/models"))
            self.assertEqual(listed["models"], [{"name": "model-latest"}])
            self.assertEqual(listed["data"], [{"id": "model-latest", "object": "model"}])
            self.assertEqual(post(door.url, "abcde")["usage"]["input_tokens"], 5)
            self.assertEqual(
                door.totals(),
                {"requests": 2, "failed": 0, "retried": 0, "input_tokens": 5, "answered_by": ["model-1.0"]},
            )
        self.assertEqual({(auth, agent) for _, _, auth, agent in service.seen}, {(f"Bearer {KEY}", "cbom-bench")})
        self.assertNotIn(KEY, json.dumps(door.totals()))

    def test_asks_a_busy_service_again_and_passes_a_refusal_through(self):
        with Service(busy=2) as service, Forwarder(service.url, KEY, pause=0) as door:
            self.assertEqual(post(door.url, "abc")["model"], "model-1.0")
            with self.assertRaises(urllib.error.HTTPError) as refused:
                post(door.url, "too long")
            self.assertEqual(refused.exception.code, 400)
            self.assertEqual(json.load(refused.exception), {"detail": {"error_type": "max_tokens_exceeded"}})
            self.assertEqual(
                door.totals(),
                {"requests": 2, "failed": 1, "retried": 2, "input_tokens": 3, "answered_by": ["model-1.0"]},
            )
        # A service that stays busy is an error for the tool, never an answer.
        with Service(busy=9) as service, Forwarder(service.url, KEY, tries=3, pause=0) as door:
            with self.assertRaises(urllib.error.HTTPError) as busy:
                post(door.url, "abc")
            self.assertEqual(busy.exception.code, 429)
            self.assertEqual(door.totals()["failed"], 1)
        with self.assertRaisesRegex(ValueError, "key"):
            Forwarder("http://127.0.0.1:9", "")

    def test_a_dead_service_is_an_error(self):
        with Forwarder("http://127.0.0.1:9", KEY, tries=2, pause=0, timeout=2) as door:
            with self.assertRaises(urllib.error.HTTPError) as dead:
                post(door.url, "abc")
            self.assertEqual(dead.exception.code, 502)


class HobaThroughTheDoor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.tool = self.work / "hoba"
        self.tool.write_text(TOOL.replace("#!/usr/bin/env python3", f"#!{sys.executable}"))
        self.tool.chmod(self.tool.stat().st_mode | stat.S_IXUSR)
        self.sources = self.work / "sources"
        self.sources.mkdir()
        (self.sources / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
        (self.sources / "b.py").write_text("print(1)\n")
        self.output = self.work / "raw"

    def options(self, url):
        return {"clef_url": url, "model": "model-latest", "key_env": "EXAMPLE_KEY", "price_per_mtok": "2"}

    def test_scan_with_a_key_records_the_endpoint_and_the_cost(self):
        with Service() as service, patch.dict(os.environ, EXAMPLE_KEY=KEY):
            options = self.options(service.url)
            claims = hoba.adapter(self.output, self.tool, **options)(self.sources)
            identity = hoba.identity(self.tool, **options)
        self.assertEqual(claims, {"a.py": {"uses": ["sha384"]}, "b.py": {"uses": []}})
        tokens = sum(len((self.sources / name).read_text()) for name in ("a.py", "b.py"))
        told = hoba.reported(self.output)
        self.assertEqual(told["input_tokens"], tokens)
        self.assertEqual(told["cost_usd"], round(tokens * 2 / 1e6, 6))
        self.assertEqual(
            told["endpoint"],
            {"url": service.url, "forwarded": True, "answered_by": ["model-1.0"], "requests": 3, "failed": 0, "retried": 0},
        )
        # The record names the real endpoint and the variable, and holds no key.
        self.assertIn(f"--clef-url {service.url} --model model-latest", identity["settings"]["command"])
        self.assertEqual(
            {key: identity["settings"][key] for key in ("key_from", "forwarded", "price_per_mtok")},
            {"key_from": "EXAMPLE_KEY", "forwarded": True, "price_per_mtok": 2.0},
        )
        kept = "".join(file.read_text() for file in self.output.iterdir()) + json.dumps([identity, told])
        self.assertNotIn(KEY, kept)

    def test_no_key_no_scan(self):
        with Service() as service, patch.dict(os.environ, EXAMPLE_KEY=""):
            with self.assertRaisesRegex(ValueError, "EXAMPLE_KEY holds no key"):
                hoba.adapter(self.output, self.tool, **self.options(service.url))(self.sources)
            self.assertEqual(service.seen, [])
        self.assertFalse((self.output / "findings.json").exists())

    def test_a_refused_scan_keeps_the_count_and_no_claims(self):
        with Service() as service, patch.dict(os.environ, EXAMPLE_KEY="another-key"):
            with self.assertRaises(subprocess.CalledProcessError):
                hoba.adapter(self.output, self.tool, **self.options(service.url))(self.sources)
        self.assertFalse((self.output / "findings.json").exists())
        endpoint = json.loads((self.output / hoba.ENDPOINT).read_text())
        self.assertEqual((endpoint["requests"], endpoint["failed"], endpoint["input_tokens"]), (1, 1, 0))

    def test_price_must_be_a_number(self):
        for value in ("cheap", "-1", "nan"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "price_per_mtok"):
                hoba.command("hoba", price_per_mtok=value)
        self.assertNotIn("--model", hoba.command("hoba"))


if __name__ == "__main__":
    unittest.main()
