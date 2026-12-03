"""A fake Validin API: a real HTTP server on 127.0.0.1 that answers from a fixture's responses.json.

responses.json is a list of rules, tried in order for each request:

    [
      {"request": "GET /api/axon/domain/dns/history/example.com",
       "body": {"records": {"A": [...]}}},
      {"request": "GET /api/axon/domain/dns/history/*", "times": 2,
       "status": 503, "body": {"error": "busy"}},
      {"request": "POST /api/projects", "query": {"limit": "10"},
       "status": 201, "body_file": "project.json"}
    ]

- `request` is "METHOD /path"; the path is matched with fnmatch, so `*` and `?` work.
- `query` (optional) must be a subset of the request's query string.
- `times` (optional) is how many requests the rule answers; then it is used up and the next
  matching rule answers. Without it, a rule answers every matching request.
- The reply is `status` (default 200) with one of `body` (sent as JSON), `text` (sent as
  text/plain) or `body_file` (a file beside responses.json, sent as JSON if it ends in .json),
  and any extra `headers`.

A request no rule matches gets a 404 with a JSON error, and is flagged in the request log.
"""

import fnmatch
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit


class Rule:
    def __init__(self, spec, base_dir):
        method, _, path = spec["request"].partition(" ")
        self.method = method.upper()
        self.path = path
        self.query = {k: str(v) for k, v in (spec.get("query") or {}).items()}
        self.remaining = spec.get("times")
        self.status = spec.get("status", 200)
        self.headers = dict(spec.get("headers") or {})
        self.spec = spec
        if "body" in spec:
            self.payload = json.dumps(spec["body"]).encode()
            self.content_type = "application/json"
        elif "text" in spec:
            self.payload = spec["text"].encode()
            self.content_type = "text/plain; charset=utf-8"
        elif "body_file" in spec:
            path_on_disk = os.path.join(base_dir, spec["body_file"])
            with open(path_on_disk, "rb") as f:
                self.payload = f.read()
            self.content_type = ("application/json" if path_on_disk.endswith(".json")
                                 else "application/octet-stream")
        else:
            self.payload = b"{}"
            self.content_type = "application/json"

    def matches(self, method, path, query):
        if self.remaining is not None and self.remaining <= 0:
            return False
        if method != self.method or not fnmatch.fnmatchcase(path, self.path):
            return False
        return all(query.get(k) == v for k, v in self.query.items())


class FakeServer:
    """Serves the rules on a free port in a background thread and records every request."""

    def __init__(self, rules_file):
        base_dir = os.path.dirname(rules_file)
        specs = []
        if os.path.exists(rules_file):
            with open(rules_file) as f:
                specs = json.load(f)
        self.rules = [Rule(spec, base_dir) for spec in specs]
        self.requests = []
        self.lock = threading.Lock()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

    def unused_rules(self):
        """Rules with `times` that were not used up: the fixture expected requests that never came."""
        return [r for r in self.rules if r.remaining]

    def _answer(self, method, raw_path, headers, body):
        parts = urlsplit(raw_path)
        query_pairs = parse_qsl(parts.query, keep_blank_values=True)
        query = dict(query_pairs)
        with self.lock:
            rule = next((r for r in self.rules if r.matches(method, parts.path, query)), None)
            if rule and rule.remaining is not None:
                rule.remaining -= 1
            self.requests.append({
                "method": method,
                "path": parts.path,
                "query": query_pairs,
                "authorization": headers.get("Authorization"),
                "body": body,
                "status": rule.status if rule else 404,
                "matched": rule is not None,
            })
        if rule is None:
            error = json.dumps({"error": f"fake server: no response for {method} {parts.path}"}).encode()
            return 404, {"Content-Type": "application/json"}, error
        return rule.status, {"Content-Type": rule.content_type, **rule.headers}, rule.payload

    def _handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = raw.decode("utf-8", "replace")
                status, headers, payload = server._answer(self.command, self.path, self.headers, body)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

            def log_message(self, *args):  # the runner prints its own request log
                pass

        return Handler
