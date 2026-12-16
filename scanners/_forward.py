"""A door on this machine to a model service that wants a key.

Some tools reach their model at a URL and cannot send a credential. The
forwarder listens on the loopback address only, passes each request on with
the key added and returns the answer as it came. It changes one thing: a
model list in the ``{"models": [{"name": ...}]}`` form is also given in the
``{"data": [{"id": ...}]}`` form that such tools look for.

A busy or rate-limited service is asked again with a growing pause, so one
refusal does not cost a whole scan. Every other answer, an error too, goes
back unchanged.

The forwarder counts requests, failures and input tokens and notes which
model ids answered. It keeps no request, no answer and never the key.
"""

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BUSY = (429, 502, 503, 504, 529)
PASSED = ("content-type", "content-encoding", "accept")
AGENT = "cbom-bench"


class Forwarder:
    def __init__(self, upstream, key, tries=7, pause=1.0, timeout=300):
        if not key:
            raise ValueError("the forwarder needs a key")
        self.upstream = upstream.rstrip("/")
        self.tries, self.pause, self.timeout = tries, pause, timeout
        self.counts = {"requests": 0, "failed": 0, "retried": 0, "input_tokens": 0}
        self.models = set()
        self.lock = threading.Lock()
        forwarder = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def forward(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size) if size else None
                headers = {name: value for name, value in self.headers.items() if name.lower() in PASSED}
                status, kind, data = forwarder.ask(self.command, self.path, body, headers, key)
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = forward

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def ask(self, method, path, body, headers, key):
        headers = {**headers, "Authorization": f"Bearer {key}", "Accept-Encoding": "identity", "User-Agent": AGENT}
        retried = 0
        for attempt in range(self.tries):
            request = urllib.request.Request(self.upstream + path, data=body, method=method, headers=headers)
            wait = self.pause * 2 ** attempt
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as answer:
                    status, kind, data = answer.status, answer.headers.get("Content-Type"), answer.read()
            except urllib.error.HTTPError as error:
                status, kind, data = error.code, error.headers.get("Content-Type"), error.read()
                after = error.headers.get("Retry-After", "")
                wait = min(60.0, float(after)) if after.replace(".", "", 1).isdigit() else wait
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                status, kind, data = 502, "application/json", json.dumps({"error": f"no answer: {type(error).__name__}"}).encode()
            if status not in BUSY or attempt == self.tries - 1:
                break
            retried += 1
            time.sleep(wait)
        document = None
        try:
            document = json.loads(data)
        except ValueError:
            pass
        if isinstance(document, dict):
            if status == 200 and "data" not in document and isinstance(document.get("models"), list):
                document["object"] = "list"
                document["data"] = [{"id": model["name"], "object": "model"} for model in document["models"]]
                data = json.dumps(document).encode()
        with self.lock:
            self.counts["requests"] += 1
            self.counts["retried"] += retried
            self.counts["failed"] += status >= 400
            if isinstance(document, dict) and status == 200:
                usage = document.get("usage")
                if isinstance(usage, dict) and isinstance(usage.get("input_tokens"), int):
                    self.counts["input_tokens"] += usage["input_tokens"]
                    if isinstance(document.get("model"), str):
                        self.models.add(document["model"])
        return status, kind or "application/json", data

    def totals(self):
        with self.lock:
            return {**self.counts, "answered_by": sorted(self.models)}

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
