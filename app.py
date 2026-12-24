"""Local, single-user HTTP interface. No remote assets or persistent storage."""
import base64
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from integrity import Session, experiments, export, CUE, EDIT, LIMIT

PAGE = Path(__file__).with_name("index.html").read_bytes()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, body, mime="application/json", code=200):
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        return self.headers.get("Host") == self.server.host

    def do_GET(self):
        if not self.allowed():
            return self.send_error(403)
        if self.path == "/":
            return self.send(PAGE, "text/html")
        if self.path == "/setup":
            return self.send(json.dumps([CUE, EDIT]).encode())
        return self.send_error(404)

    def do_POST(self):
        if (not self.allowed() or self.headers.get("Origin") != "http://" + self.server.host
                or self.headers.get_content_type() != "application/json"):
            return self.send_error(403)
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 6 * 1024 * 1024:
                return self.send_error(413)
            form = json.loads(self.rfile.read(size))
            if self.path == "/tests":
                rows = experiments()
                data = dict(rows=rows, csv=export(rows))
            elif self.path == "/check":
                if type(form["different"]) is not bool:
                    raise ValueError
                left, right = [base64.b64decode(form[k], validate=True) for k in ("left", "right")]
                data = self.server.session.compare(left, right, form["different"])
            else:
                return self.send_error(404)
            self.send(json.dumps(data).encode())
        except (ValueError, TypeError, KeyError, RecursionError, OSError):
            self.send(b'{"error":"Check inputs and sample files."}', code=400)


def create_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.host = "127.0.0.1:" + str(srv.server_port)
    srv.session = Session()
    return srv


if __name__ == "__main__":
    import sys
    with create_server() as server:
        url = "http://" + server.host
        print(url, flush=True)
        print("Keep this terminal open. Press Ctrl+C to stop.")
        if "--no-browser" not in sys.argv:
            threading.Timer(.4, webbrowser.open, args=(url,)).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
