"""Kiểm thử --exclude (loại trừ URL) và --seed-url."""

from __future__ import annotations

import pytest
from conftest import LabHandler

from scanner.cli import main
from scanner.crawler import Crawler
from scanner.engine import Engine
from scanner.http_client import HttpClient
from scanner.injection import build_points
from scanner.models import Form, FormInput, Page
from scanner.scope import compile_exclude, is_excluded


def test_compile_and_match():
    pats = compile_exclude([r"setup\.php", "", "  ", "LOGOUT"])
    assert len(pats) == 2
    assert is_excluded("http://x/setup.php", pats)
    assert is_excluded("http://x/a?x=logout", pats)  # không phân biệt hoa/thường, tìm trong query
    assert not is_excluded("http://x/security.php", pats)
    assert not is_excluded("http://x/", [])


def test_invalid_regex_rejected():
    with pytest.raises(ValueError):
        compile_exclude(["("])


def test_crawler_never_requests_excluded(lab_server):
    pages = Crawler(HttpClient(timeout=3), max_depth=2, exclude=compile_exclude(["^/about$", "chain"])).crawl(lab_server + "/")
    urls = {p.url for p in pages}
    assert f"{lab_server}/about" not in urls and f"{lab_server}/chain1" not in urls
    assert f"{lab_server}/secure" in urls
    assert "/about" not in LabHandler.hits and "/chain1" not in LabHandler.hits
    home = next(p for p in pages if p.url == f"{lab_server}/")
    assert all("about" not in link for link in home.links)


def test_crawler_drops_excluded_form_actions(lab_server):
    pages = Crawler(HttpClient(timeout=3), max_depth=0, exclude=compile_exclude(["/search"])).crawl(lab_server + "/")
    assert all("/search" not in f.action for f in pages[0].forms)
    assert any(f.action.endswith("/login") for f in pages[0].forms)


def test_build_points_skips_excluded():
    form = Form("http://x/security.php", "POST", [FormInput("level", "text")])
    ok = Form("http://x/search", "POST", [FormInput("q", "text")])
    pages = [Page("http://x/", 200, 0, "text/html", forms=[form, ok],
                  links=["http://x/setup.php?a=1", "http://x/b?id=1"])]
    keys = {(p.url, p.param) for p in build_points(pages, "http://x/", exclude=compile_exclude([r"setup\.php|security\.php"]))}
    assert keys == {("http://x/search", "q"), ("http://x/b", "id")}
    assert len(build_points(pages, "http://x/")) == 4  # không loại trừ thì có đủ


def test_engine_active_checks_do_not_post_to_excluded(mini_lab_url):
    # /guestbook và /search đều có điểm chèn; loại trừ guestbook thì không có POST nào tới đó
    eng = Engine(HttpClient(timeout=3), max_depth=2, exclude=["guestbook"])
    result = eng.scan(mini_lab_url + "/")
    assert not any("guestbook" in f.url for f in result.findings)
    assert not any("guestbook" in p.url for p in result.pages)


def test_cli_exclude_repeatable_and_bad_regex(mini_lab_url, capsys):
    assert main(["scan", mini_lab_url + "/", "--checks", "headers", "--no-save",
                 "--exclude", "guestbook", "--exclude", "item"]) == 0
    out = capsys.readouterr().out
    assert "guestbook" not in out.split("== Phát hiện")[0].split("== Form")[0]
    assert main(["scan", mini_lab_url + "/", "--no-save", "--exclude", "("]) == 2


def test_seed_url_added_and_same_origin_only(lab_server):
    seeds = [lab_server + "/chain3", "http://example.com/x"]
    pages = Crawler(HttpClient(timeout=3), max_depth=0, seed_urls=seeds).crawl(lab_server + "/")
    urls = {p.url for p in pages}
    assert urls == {f"{lab_server}/", f"{lab_server}/chain3"}


def test_seed_url_respects_exclude(lab_server):
    pages = Crawler(HttpClient(timeout=3), max_depth=0, seed_urls=[lab_server + "/chain3"],
                    exclude=compile_exclude(["chain3"])).crawl(lab_server + "/")
    assert len(pages) == 1


def test_cli_seed_url_rejects_non_lab(mini_lab_url):
    assert main(["scan", mini_lab_url + "/", "--no-save", "--seed-url", "http://example.com/"]) == 2


def test_web_form_exclude_field():
    from scanner.web import create_app
    app = create_app(db_path=":memory:")
    c = app.test_client()
    html = c.get("/").get_data(as_text=True)
    assert 'name="exclude"' in html
    with c.session_transaction() as s:
        s["csrf"] = "t"
    r = c.post("/scan", data={"csrf_token": "t", "target": "http://127.0.0.1:9/", "max_depth": "1",
                              "max_pages": "1", "delay": "0", "max_requests": "1",
                              "check_headers": "1", "exclude": "("})
    assert r.status_code == 400
    assert "Regex loại trừ không hợp lệ" in r.get_data(as_text=True)
