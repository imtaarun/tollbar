"""A tiny fake API for tests. It echoes back what it received, including the
Authorization header, so tests can check tollbar swapped the key."""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def handle_any(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        answer = {
            "method": self.command,
            "path": self.path,
            "authorization": self.headers.get("authorization"),
            "body": body,
        }
        # /redirect points somewhere else, to test that tollbar does not follow it.
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("location", "http://127.0.0.1:7980/landed")
            self.send_header("content-length", "0")
            self.end_headers()
            return
        # /leak makes the "service" send the real key back, to test redaction.
        if self.path.startswith("/leak"):
            answer["oops"] = "your key is " + (self.headers.get("authorization") or "")
        data = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
