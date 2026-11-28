from conftest import LabHandler

from scanner.crawler import Crawler, extract_forms, extract_links, normalize_url
from scanner.http_client import HttpClient


def crawl(base, **kw):
    return Crawler(HttpClient(timeout=3), **kw).crawl(base + "/")


def test_crawl_finds_same_origin_pages(lab_server):
    pages = crawl(lab_server, max_depth=1)
    urls = {p.url for p in pages}
    assert urls == {
        f"{lab_server}/",
        f"{lab_server}/about",
        f"{lab_server}/secure",
        f"{lab_server}/chain1",
    }  # /search chỉ là action của form, crawler không tự gửi form


def test_logout_static_external_and_mailto_are_not_requested(lab_server):
    crawl(lab_server, max_depth=2)
    assert "/logout" not in LabHandler.hits
    assert "/files/logo.png" not in LabHandler.hits
    assert "/outside" not in LabHandler.hits


def test_fragment_links_are_deduplicated(lab_server):
    crawl(lab_server, max_depth=1)
    assert LabHandler.hits.count("/about") == 1


def test_max_depth_limits_chain(lab_server):
    pages = crawl(lab_server, max_depth=2)
    urls = {p.url for p in pages}
    assert f"{lab_server}/chain2" in urls
    assert f"{lab_server}/chain3" not in urls  # depth 3
    assert max(p.depth for p in pages) == 2


def test_max_pages_limit(lab_server):
    pages = crawl(lab_server, max_depth=3, max_pages=2)
    assert len(pages) == 2


def test_depth_zero_only_start_page(lab_server):
    pages = crawl(lab_server, max_depth=0)
    assert [p.url for p in pages] == [f"{lab_server}/"]


def test_forms_parsed_from_home(lab_server):
    home = crawl(lab_server, max_depth=0)[0]
    assert len(home.forms) == 3
    search, login, bare = home.forms
    assert (search.method, search.action) == ("GET", f"{lab_server}/search")
    assert [(i.name, i.type, i.value) for i in search.inputs] == [("q", "text", "abc")]
    assert login.method == "POST"
    by_name = {i.name: i for i in login.inputs}
    assert set(by_name) == {"user", "pass", "note", "role"}  # submit không có name -> bỏ
    assert by_name["pass"].type == "password"
    assert by_name["note"].value == "hi"
    assert by_name["role"].value == "b"
    # form không có action/method: mặc định GET và gửi về chính trang đó
    assert bare.method == "GET"
    assert bare.action == f"{lab_server}/"


def test_page_records_headers_and_separate_set_cookie_lines(lab_server):
    home = crawl(lab_server, max_depth=0)[0]
    assert home.status_code == 200 and home.is_html
    assert home.headers["content-type"].startswith("text/html")
    assert home.set_cookies == ["sid=abc123", "pref=dark; Path=/"]


def test_non_html_is_recorded_but_not_parsed(lab_server):
    pages = Crawler(HttpClient(timeout=3)).crawl(lab_server + "/json")
    assert len(pages) == 1 and not pages[0].is_html
    assert pages[0].links == [] and pages[0].forms == []


def test_redirect_to_other_origin_is_dropped(lab_server):
    assert Crawler(HttpClient(timeout=3)).crawl(lab_server + "/redirect-out") == []


def test_unreachable_target_returns_empty():
    client = HttpClient(timeout=1)
    assert Crawler(client).crawl("http://127.0.0.1:1/") == []
    assert client.last_error


def test_extract_links_unit():
    html = (
        '<a href="/a">a</a><a href="b">b</a><a href="/user/logout">x</a>'
        '<a href="/ok">Sign out</a><a href="javascript:void(0)">j</a><a href="#top">t</a>'
    )
    assert extract_links(html, "http://h/dir/") == ["http://h/a", "http://h/dir/b"]


def test_extract_forms_unit_unknown_method_falls_back_to_get():
    forms = extract_forms('<form method="dialog" action="x"><input name="a"></form>', "http://h/p/")
    assert forms[0].method == "GET" and forms[0].action == "http://h/p/x"


def test_normalize_url():
    assert normalize_url("HTTP://Example.COM/a#frag") == "http://example.com/a"


def test_set_cookie_collected_from_redirect_hops():
    """DVWA cấp PHPSESSID ở phản hồi 302 rồi mới chuyển tới login.php; cookie đó không được bỏ sót."""
    from types import SimpleNamespace

    from scanner.crawler import _set_cookie_lines

    def fake(*cookies):
        raw = SimpleNamespace(headers=SimpleNamespace(getlist=lambda name: list(cookies)))
        return SimpleNamespace(raw=raw, headers={}, history=[])

    hop, final = fake("PHPSESSID=abc; path=/"), fake("PHPSESSID=abc; path=/", "security=low")
    final.history = [hop]
    assert _set_cookie_lines(final) == ["PHPSESSID=abc; path=/", "security=low"]
