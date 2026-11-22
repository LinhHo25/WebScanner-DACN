"""Máy chủ HTTP cục bộ (127.0.0.1, cổng ngẫu nhiên) dùng làm mục tiêu cho các test."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HOME = """<html><body>
<a href="/about">About</a>
<a href="/secure">Secure</a>
<a href="/logout">Đăng xuất</a>
<a href="/chain1">Chain</a>
<a href="/files/logo.png">logo</a>
<a href="http://example.com/outside">outside</a>
<a href="mailto:a@b.c">mail</a>
<a href="/about#section">About lại (fragment)</a>
<form action="/search" method="get"><input name="q" type="text" value="abc"></form>
<form action="/login" method="POST">
  <input name="user"><input name="pass" type="password">
  <textarea name="note">hi</textarea>
  <select name="role"><option value="a">A</option><option value="b" selected>B</option></select>
  <input type="submit" value="Go">
</form>
<form><input name="x"></form>
</body></html>"""

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class LabHandler(BaseHTTPRequestHandler):
    hits: list[str] = []
    user_agents: list[str] = []

    def log_message(self, *args):  # im lặng
        pass

    def _send(self, body: str, headers: dict | None = None, cookies=(), ctype="text/html", code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        LabHandler.hits.append(path)
        LabHandler.user_agents.append(self.headers.get("User-Agent", ""))
        if path == "/":
            # Không có header bảo mật; 2 cookie thiếu cờ (2 dòng Set-Cookie riêng)
            self._send(HOME, cookies=["sid=abc123", "pref=dark; Path=/"])
        elif path == "/about":
            self._send('<a href="/">home</a>')
        elif path == "/secure":
            self._send(
                '<a href="/">home</a>',
                headers=SECURE_HEADERS,
                cookies=["sid=zzz; HttpOnly; Secure; SameSite=Lax"],
            )
        elif path == "/logout":
            self._send("bye")
        elif path == "/chain1":
            self._send('<a href="/chain2">c2</a>')
        elif path == "/chain2":
            self._send('<a href="/chain3">c3</a>')
        elif path == "/chain3":
            self._send("<p>end</p>")
        elif path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.end_headers()
        elif path == "/json":
            self._send('{"a": 1}', ctype="application/json")
        elif path == "/slow":
            time.sleep(1.5)
            self._send("slow")
        else:
            self._send("not found", code=404)


@pytest.fixture(scope="session")
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    yield f"http://{host}:{port}"
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def _reset_hits():
    LabHandler.hits.clear()
    LabHandler.user_agents.clear()
    yield


# ---------- mini lab (lab/mini_lab.py) chạy trong thread ----------
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab"))


def _serve(soft404: bool):
    import mini_lab

    server = mini_lab.create_server(0, soft404=soft404)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope="session")
def mini_lab_url():
    server, url = _serve(False)
    yield url
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="session")
def mini_lab_soft404_url():
    server, url = _serve(True)
    yield url
    server.shutdown()
    server.server_close()
