"""Kiểm thử exposed_files: ưu tiên thư mục đã thấy khi crawl, thư mục thường gặp (external/...),
và bản sao lưu của file mã nguồn (settings.php.bak) trên một máy chủ giả có/không có soft 404."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scanner.checks import exposed_files
from scanner.checks.exposed_files import ExposedFilesCheck
from scanner.crawler import Crawler
from scanner.http_client import HttpClient

HOME = '<html><body><a href="/modules/core/index.php">core</a></body></html>'
APACHE = '<html><head><title>Index of /{d}</title></head><body><h1>Index of /{d}</h1>{rows}</body></html>'
PHP_SRC = "<?php\n$db_password = 'lab-secret';\n"


def make_handler(soft404: bool):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            code, ctype, body = 200, "text/html", None
            if path == "/":
                body = HOME
            elif path == "/modules/core/index.php":
                body = "<p>core</p>"
            elif path == "/modules/core/":
                body = APACHE.format(d="modules/core", rows='<a href="settings.php">settings.php</a>'
                                     '<a href="settings.php.bak">settings.php.bak</a><a href="/">Parent Directory</a>')
            elif path == "/external/":
                body = APACHE.format(d="external", rows="<a href='x.txt'>x.txt</a>")
            elif path == "/modules/core/settings.php":
                body = "<p>đã thực thi, không lộ mã</p>"
            elif path in ("/modules/core/settings.php.bak", "/modules/core/index.php~"):
                ctype, body = "text/plain", PHP_SRC
            elif soft404:
                body = HOME  # soft 404: mọi đường dẫn khác trả trang chủ với 200
            else:
                code, body = 404, "not found"
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return H


@pytest.fixture(params=[False, True], ids=["404", "soft404"])
def site(request):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(request.param))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def run_check(url, max_requests=400):
    client = HttpClient(timeout=3)
    pages = Crawler(client, max_depth=2).crawl(url + "/")
    check = ExposedFilesCheck(max_requests=max_requests)
    check.bind(client)
    return check.run(url + "/", pages)


def test_common_dirs_cover_typical_names():
    for d in ("external/", "vendor/", "includes/", "lib/", "assets/", "uploads/", "backup/", "config/"):
        assert d in exposed_files.COMMON_DIRS


def test_listing_found_for_common_and_crawled_dirs(site):
    urls = {f.url for f in run_check(site) if f.type == "directory-listing"}
    assert urls == {site + "/external/", site + "/modules/core/"}


def test_crawled_dirs_are_prioritised_over_guesses(site, monkeypatch):
    monkeypatch.setattr(exposed_files, "MAX_DIRS", 4)  # chỉ đủ chỗ cho thư mục đã thấy + vài đoán
    urls = {f.url for f in run_check(site) if f.type == "directory-listing"}
    assert site + "/modules/core/" in urls  # thư mục thật của ứng dụng không bị cắt dù giới hạn nhỏ


def test_backup_of_known_script_found_without_false_positives(site):
    files = {f.url: f for f in run_check(site) if f.type == "exposed-file"}
    # settings.php.bak có trong listing; index.php~ do đoán hậu tố từ trang đã crawl
    assert set(files) == {site + "/modules/core/settings.php.bak", site + "/modules/core/index.php~"}
    assert all(f.severity.value == "HIGH" and "<?php" in f.evidence for f in files.values())


def test_backup_probing_respects_request_cap(site):
    client = HttpClient(timeout=3)
    pages = Crawler(client, max_depth=1).crawl(site + "/")
    check = ExposedFilesCheck(max_requests=10)
    check.bind(client)
    n = client.request_count
    check.run(site + "/", pages)
    assert client.request_count - n == 10
