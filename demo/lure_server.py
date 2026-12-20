"""Local fake AiTM-style lure for the demo.

    /share   a "file shared with you" page whose "View Document" link goes to /login on another host
    /login   a fake Microsoft sign-in form
    /benign  an ordinary page

Nothing here talks to the internet. Run it with a port argument (default 8765).
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765

LOGIN = b"""<html><head><title>Sign in to your account</title></head><body>
<h1>Microsoft</h1><form action="/post" method="post">
<input type="email" name="loginfmt"><input type="password" name="passwd">
<button>Sign in</button></form></body></html>"""

SHARE = (
    "<html><title>Q4-Invoice.pdf - Shared</title><body><p>A file was shared with you.</p>"
    f'<a href="http://localhost:{PORT}/login">View Document</a></body></html>'
).encode()

PAGES = {
    "/share": SHARE,
    "/login": LOGIN,
    "/benign": b"<html><title>Hello</title><body>Just a normal page, nothing here.</body></html>",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body or b"not found")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
