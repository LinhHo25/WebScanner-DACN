"""Kiểm thử --js-discovery: tìm endpoint trong JavaScript của ứng dụng SPA."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scanner.cli import build_parser, main
from scanner.crawler import Crawler
from scanner.engine import Engine
from scanner.http_client import HttpClient
from scanner.js_discovery import extract_endpoints, script_urls, select_endpoints
from scanner.scope import compile_exclude

JS = r"""
var a = this.http.get("/api/Products");
var b = this.http.get(`${this.hostServer}/rest/products/search?q=${t}`);
var c = this.http.get(`${this.host}/api/Users/${id}/profile`);
var d = this.http.post("/rest/user/reset-password", x);
var e = this.http.get('/rest/user/change-password?current=' + p);
var f = "/assets/logo.png", g = "/main.js", h = "//cdn.example.com/x", k = "/a", l = "/^[a-z]+$/";
var m = "http://evil.example/api/Steal";
var n = "/ftp/legal.md?x=1";
"""


def test_extract_endpoints_handles_quotes_and_template_literals():
    eps = extract_endpoints(JS)
    assert "/api/Products" in eps
    assert "/rest/products/search?q=" in eps  # ${...} đứng đầu bị bỏ, ${t} cuối query để trống
    assert "/api/Users/1/profile" in eps  # ${id} trong đường dẫn thay bằng 1
    assert "/ftp/legal.md?x=1" in eps
    assert not any("logo.png" in e or "main.js" in e for e in eps)  # tài nguyên tĩnh
    assert not any(e.startswith("//") for e in eps)
    assert "/a" not in eps and not any("[a-z]" in e for e in eps)  # rác / regex
    assert not any("evil.example" in e for e in eps)  # URL tuyệt đối không phải đường dẫn


def test_select_endpoints_filters_dangerous_excluded_and_orders_api_first():
    eps = extract_endpoints(JS) + ["/zzz-page", "/rest/skipme"]
    out = select_endpoints("http://127.0.0.1:9/", eps, compile_exclude([r"skipme"]))
    assert not any("reset-password" in u or "change-password" in u for u in out)
    assert not any("skipme" in u for u in out)
    assert out[0].startswith("http://127.0.0.1:9/") and "/zzz-page" in " ".join(out)
    assert out.index("http://127.0.0.1:9/api/Products") < out.index("http://127.0.0.1:9/zzz-page")


def test_select_endpoints_limit():
    eps = [f"/api/item{chr(97 + i % 26)}{chr(97 + i // 26)}x" for i in range(100)]
    assert len(select_endpoints("http://127.0.0.1:9/", eps, limit=7)) == 7


def test_script_urls():
    html = '<script src="/main.js"></script><script src="a/b.js"></script><script>1</script>' \
           '<script src="http://other.example/x.js"></script>'
    assert script_urls(html, "http://h/dir/") == [
        "http://h/main.js", "http://h/dir/a/b.js", "http://other.example/x.js"]


# ---------- SPA giả: HTML rỗng + main.js chứa endpoint, endpoint tìm kiếm dính SQLi (lỗi MySQL) ----------
class SpaHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, *a):
        pass

    def _send(self, body, ctype="text/html", code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        SpaHandler.hits.append(self.path)
        path, _, query = self.path.partition("?")
        if path == "/":
            self._send('<html><body><app-root></app-root><script src="/main.js"></script>'
                       '<script src="http://other.example/ext.js"></script></body></html>')
        elif path == "/main.js":
            self._send(JS.replace("/api/Products", "/api/Items"), "application/javascript")
        elif path == "/rest/products/search":
            q = query.partition("q=")[2]
            if "'" in q or "%27" in q:
                self._send("You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
                           "server version", "text/plain", 500)
            else:
                self._send(json.dumps({"data": []}), "application/json")
        elif path == "/api/Items":
            self._send('{"data": [1]}', "application/json")
        else:
            self._send("nf", "text/plain", 404)


@pytest.fixture(scope="module")
def spa_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), SpaHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_crawler_without_flag_sees_only_the_shell(spa_url):
    pages = Crawler(HttpClient()).crawl(spa_url + "/")
    assert [p.url for p in pages] == [spa_url + "/"]


def test_crawler_with_flag_adds_js_endpoints(spa_url):
    SpaHandler.hits.clear()
    c = Crawler(HttpClient(), js_discovery=True)
    pages = c.crawl(spa_url + "/")
    urls = {p.url for p in pages}
    assert spa_url + "/rest/products/search?q=" in urls and spa_url + "/api/Items" in urls
    assert c.js_endpoints and all(u.startswith(spa_url) for u in c.js_endpoints)
    assert not any("other.example" in h for h in SpaHandler.hits)  # script khác origin không được tải
    assert not any("reset-password" in h or "change-password" in h for h in SpaHandler.hits)


def test_crawler_js_discovery_respects_exclude(spa_url):
    SpaHandler.hits.clear()
    Crawler(HttpClient(), js_discovery=True, exclude=compile_exclude([r"products/search"])).crawl(spa_url + "/")
    assert not any(h.startswith("/rest/products/search") for h in SpaHandler.hits)


def test_engine_detects_sqli_only_with_js_discovery(spa_url):
    plain = Engine(max_depth=1, js_discovery=False).scan(spa_url + "/")
    assert not any(f.type == "sql-injection" for f in plain.findings)
    assert plain.js_endpoints == []
    res = Engine(max_depth=1, js_discovery=True).scan(spa_url + "/")
    assert any(f.type == "sql-injection" and f.param == "q" for f in res.findings)
    assert res.js_endpoints and res.request_count > plain.request_count


def test_cli_flag_and_json_output(spa_url, tmp_path, capsys):
    out = tmp_path / "r.json"
    rc = main(["scan", spa_url + "/", "--js-discovery", "--no-save", "--checks", "sqli",
               "--format", "json", "-o", str(out)])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["js_endpoints"] and data["request_count"] > 0
    assert any(f["type"] == "sql-injection" for f in data["findings"])
    args = build_parser().parse_args(["scan", "http://127.0.0.1/", "--js-discovery"])
    assert args.js_discovery is True
    assert build_parser().parse_args(["scan", "http://127.0.0.1/"]).js_discovery is False
