"""One localhost response for the Desktop response preview benchmark."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys

case = sys.argv[1]
content_type, chunk, count = {
    "small": lambda: ("text/plain; charset=utf-8", "café ✓".encode(), 1),
    "json": lambda: ("application/json", b'{"items":[' + b"1," * 450_000 + b"0]}", 1),
    "large": lambda: ("text/plain", b"x" * (64 * 1024), 512),
}[case]()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(chunk) * count))
        self.end_headers()
        try:
            for _ in range(count):
                self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass  # Client may close early once capture limits are reached.


with HTTPServer(("127.0.0.1", 0), Handler) as server:
    print(server.server_port, flush=True)
    server.handle_request()
