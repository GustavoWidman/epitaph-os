"""A server on this machine that has releases as GitHub shows them."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading


class Pages(BaseHTTPRequestHandler):
    """The pages of the releases: `latest` leads to the newest one."""

    def do_HEAD(self):
        self.answer()

    def do_GET(self):
        self.answer()

    def answer(self):
        server = self.server
        if self.path == "/latest":
            self.send_response(302)
            self.send_header("Location", f"/tag/{server.latest}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"" if self.path.startswith("/tag/") else server.files.get(self.path)
        self.send_response(404 if body is None else 200)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        if self.command == "GET" and body:
            server.sent.append(self.path)
            if server.meet and self.path.endswith(".zst"):
                server.meet.wait(20)
            self.wfile.write(body[: len(body) // 2] if server.cuts else body)

    def log_message(self, *_):
        pass


class Releases(ThreadingHTTPServer):
    """`files` has what is at each path below `address`, and `latest` is the
    tag of the newest release."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Pages)
        self.address = f"http://127.0.0.1:{self.server_port}"
        self.files = {}
        self.latest = None
        # The paths that were downloaded.
        self.sent = []
        # Whether each download ends halfway.
        self.cuts = False
        # A barrier that the downloads of images wait at.
        self.meet = None
        threading.Thread(target=self.serve_forever, daemon=True).start()
