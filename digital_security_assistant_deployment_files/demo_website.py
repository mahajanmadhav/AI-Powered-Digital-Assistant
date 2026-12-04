"""Deliberately weak local website used only for an authorised classroom demo."""
from http.server import BaseHTTPRequestHandler, HTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "demo_session=classroom-example")
        self.end_headers()
        self.wfile.write(b"""<!doctype html><title>Local security-review demo</title>
        <h1>Controlled local demonstration</h1>
        <form action='http://localhost:8000/submit'><input name='email'><button>Submit</button></form>
        <img src='http://example.invalid/demo-image.png' alt='intentional mixed-content example'>""")


if __name__ == "__main__":
    print("Demo site running at http://localhost:8000 — stop with Ctrl+C")
    HTTPServer(("127.0.0.1", 8000), DemoHandler).serve_forever()
