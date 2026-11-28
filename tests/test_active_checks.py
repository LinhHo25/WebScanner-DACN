"""Kiểm thử các plugin chủ động (sqli, xss, exposed_files) trên mini lab và khung ActiveCheck."""

from __future__ import annotations

from scanner.checks import AVAILABLE_CHECKS, ActiveCheck, checks_by_name
from scanner.checks.exposed_files import ExposedFilesCheck
from scanner.checks.sqli import SqlInjectionCheck, match_db_error, similarity
from scanner.checks.xss import analyze_reflection, make_payload
from scanner.crawler import Crawler
from scanner.engine import Engine
from scanner.http_client import HttpClient
from scanner.injection import build_points, is_dangerous
from scanner.models import Form, FormInput, Page


def scan(url, names):
    client = HttpClient(timeout=3)
    return Engine(client, checks=checks_by_name(names), max_depth=2).scan(url)


def hit(findings, type_, path_part, param=None):
    return [f for f in findings if f.type == type_ and path_part in f.url and (param is None or f.param == param)]


# ---------- khung ----------
def test_registry_and_default():
    assert {"headers", "sqli", "xss", "exposed_files"} <= set(AVAILABLE_CHECKS)
    assert isinstance(checks_by_name(["sqli"])[0], ActiveCheck)


def test_engine_binds_client():
    client = HttpClient(timeout=3)
    check = SqlInjectionCheck()
    Engine(client, checks=[check], max_depth=0).scan("http://127.0.0.1:1/")
    assert check.client is client


def test_http_client_post_and_params(lab_server):
    c = HttpClient(timeout=3)
    assert c.request("GET", lab_server + "/about", params={"a": "1"}).status_code == 200
    assert c.post(lab_server + "/about", data={"a": "1"}) is not None
    assert c.request_count == 2


def test_request_cap(mini_lab_url):
    client = HttpClient(timeout=3)
    pages = Crawler(client, max_depth=2).crawl(mini_lab_url + "/")
    before = client.request_count
    check = SqlInjectionCheck(max_requests=5)
    check.bind(client)
    check.run(mini_lab_url + "/", pages)
    assert check.used == 5
    assert client.request_count - before == 5


def test_dangerous_actions_never_used():
    assert is_dangerous("http://x/logout") and is_dangerous("http://x/user/delete?id=1")
    assert is_dangerous("http://x/change-password")
    form_ok = Form("http://x/s", "POST", [FormInput("q", "text")])
    form_bad = Form("http://x/account/delete", "POST", [FormInput("q", "text")])
    form_pw = Form("http://x/login", "POST", [FormInput("user"), FormInput("pass", "password")])
    pages = [Page("http://x/", 200, 0, "text/html", forms=[form_ok, form_bad, form_pw],
                  links=["http://x/a?id=1&id2=2", "http://x/logout?x=1", "http://y/b?z=1"])]
    pts = build_points(pages, "http://x/")
    keys = {(p.method, p.url, p.param) for p in pts}
    assert ("POST", "http://x/s", "q") in keys
    assert ("GET", "http://x/a", "id") in keys and ("GET", "http://x/a", "id2") in keys
    assert not any("delete" in k[1] or "logout" in k[1] or "y/b" in k[1] for k in keys)
    assert ("POST", "http://x/login", "pass") not in keys and ("POST", "http://x/login", "user") in keys


def test_build_points_dedup_and_cap():
    links = [f"http://x/p?id={i}" for i in range(100)]
    pts = build_points([Page("http://x/", 200, 0, "text/html", links=links)], "http://x/", max_points=10)
    assert len(pts) == 1  # cùng (GET, /p, id): khử trùng lặp
    links = [f"http://x/p{i}?id=1" for i in range(100)]
    assert len(build_points([Page("http://x/", 200, 0, "text/html", links=links)], "http://x/", max_points=10)) == 10


# ---------- SQLi ----------
def test_sqli_error_signatures():
    assert match_db_error("You have an error in your SQL syntax; check")[0] == "MySQL/MariaDB"
    assert match_db_error('ERROR: syntax error at or near "x"')[0] == "PostgreSQL"
    assert match_db_error('near "x": syntax error')[0] == "SQLite"
    assert match_db_error("Unclosed quotation mark after the character string")[0] == "Microsoft SQL Server"
    assert match_db_error("ORA-01756: quoted string not properly terminated")[0] == "Oracle"
    assert match_db_error("<p>Xin chào, syntax is fine</p>") is None
    assert similarity("abc", "abc") == 1.0


def test_sqli_true_positives(mini_lab_url):
    r = scan(mini_lab_url + "/", ["sqli"])
    err = hit(r.findings, "sql-injection", "/search", "q")
    assert err and "SQLite" in err[0].evidence and err[0].severity.value == "HIGH"
    boolean = hit(r.findings, "sql-injection", "/item", "id")
    assert boolean and "đúng/sai" in boolean[0].description and "AND" in boolean[0].evidence


def test_sqli_negative_controls(mini_lab_url):
    r = scan(mini_lab_url + "/", ["sqli"])
    for path in ("/safe", "/echo", "/xss", "/guestbook"):
        assert not hit(r.findings, "sql-injection", path), path


# ---------- XSS ----------
def test_xss_analyze_reflection():
    m = "xsabc12345"
    assert analyze_reflection(f"<p>{make_payload(m)}</p>", m)[0] == "thẻ HTML"
    assert analyze_reflection("<p>xsabc12345&#x27;&quot;&lt;zzxsabc12345&gt;</p>", m) is None
    assert analyze_reflection(f"<input value=\"{m}'\"<zz{m}>\">", m) is not None
    assert analyze_reflection(f"<input value=\"{m}'&quot;&lt;zz{m}&gt;\">", m) is None
    assert analyze_reflection(f"<textarea>{make_payload(m)}</textarea>", m) is None
    assert analyze_reflection("<p>không có gì</p>", m) is None


def test_xss_true_positives(mini_lab_url):
    r = scan(mini_lab_url + "/", ["xss"])
    refl = hit(r.findings, "xss-reflected", "/xss", "q")
    assert refl and refl[0].severity.value == "MEDIUM"
    stored = hit(r.findings, "xss-stored", "/guestbook")
    assert stored and stored[0].severity.value == "HIGH"
    assert "name" in stored[0].param and "message" in stored[0].param
    assert not hit(r.findings, "xss-reflected", "/guestbook")  # không báo trùng


def test_xss_negative_controls(mini_lab_url):
    r = scan(mini_lab_url + "/", ["xss"])
    for path in ("/echo", "/safe", "/item", "/search"):
        assert not hit(r.findings, "xss-reflected", path), path


# ---------- exposed_files ----------
def test_exposed_files_true_positives(mini_lab_url):
    r = scan(mini_lab_url + "/", ["exposed_files"])
    assert hit(r.findings, "exposed-file", "/.git/HEAD")[0].severity.value == "HIGH"
    assert hit(r.findings, "exposed-file", "/.git/config")
    assert hit(r.findings, "exposed-file", "/.env")[0].severity.value == "HIGH"
    assert hit(r.findings, "directory-listing", "/files/")[0].severity.value == "MEDIUM"
    robots = hit(r.findings, "robots-txt", "/robots.txt")[0]
    assert robots.severity.value == "INFO" and "/admin/" in robots.evidence and "/backup/" in robots.description
    # lab không có phpinfo/backup -> không được báo
    assert not hit(r.findings, "exposed-file", "phpinfo")
    assert not hit(r.findings, "exposed-file", "backup.zip")
    assert not hit(r.findings, "exposed-file", "web.config")


def test_exposed_files_soft404_no_false_positive(mini_lab_soft404_url):
    r = scan(mini_lab_soft404_url + "/", ["exposed_files"])
    found = {f.param for f in r.findings if f.type == "exposed-file"}
    assert found == {".git/HEAD", ".git/config", ".env"}  # đúng 3 file có thật, không dương tính giả
    assert [f.url for f in r.findings if f.type == "directory-listing"] == [mini_lab_soft404_url + "/files/"]


def test_exposed_files_unreachable_returns_nothing():
    check = ExposedFilesCheck()
    check.bind(HttpClient(timeout=1))
    assert check.run("http://127.0.0.1:1/", []) == []


def test_exposed_files_request_cap(mini_lab_url):
    check = ExposedFilesCheck(max_requests=6)
    client = HttpClient(timeout=3)
    check.bind(client)
    pages = Crawler(client, max_depth=0).crawl(mini_lab_url + "/")
    n = client.request_count
    check.run(mini_lab_url + "/", pages)
    assert client.request_count - n == 6


def test_all_checks_default_run(mini_lab_url):
    r = Engine(HttpClient(timeout=3), max_depth=2).scan(mini_lab_url + "/")
    types = {f.type for f in r.findings}
    assert {"sql-injection", "xss-reflected", "xss-stored", "exposed-file", "directory-listing",
            "missing-security-header"} <= types
    assert not r.errors


def test_cli_max_requests(mini_lab_url, capsys):
    from scanner.cli import main

    assert main(["scan", mini_lab_url + "/", "--checks", "sqli", "--max-requests", "1", "--no-save"]) == 0
    assert "== Phát hiện (0) ==" in capsys.readouterr().out


def test_sqli_boolean_retries_with_valid_id_when_default_value_missing():
    """Form có ô id trống bị điền "test": trang 'không tồn tại' không phân biệt đúng/sai.
    Plugin phải thử lại với giá trị 1 (DVWA sqli_blind, mức Low)."""
    from scanner.injection import InjectionPoint

    class Fake(SqlInjectionCheck):
        def _fetch(self, point, value):
            exists = value == "1" or value.startswith("1 AND 5=5") or value.startswith("1 AND 1=1") \
                or value.startswith("1' AND '1'='1") or value.startswith("1' AND '5'='5")
            return "<pre>User ID exists in the database.</pre>" if exists else "<pre>User ID is MISSING from the database.</pre>"

    point = InjectionPoint("GET", "http://x/blind/", "id", {"id": "test", "Submit": "Submit"})
    finding = Fake()._test_point(point)
    assert finding is not None and finding.param == "id"


def test_sqli_boolean_no_retry_for_real_values():
    from scanner.injection import InjectionPoint

    calls = []

    class Fake(SqlInjectionCheck):
        def _fetch(self, point, value):
            calls.append(value)
            return "<p>MISSING</p>"

    assert Fake()._test_point(InjectionPoint("GET", "http://x/", "id", {"id": "abc"})) is None
    assert "1" not in calls  # giá trị gốc do người dùng/trang cung cấp thì không thay bằng 1


def test_sqli_boolean_exact_compare_on_large_stable_page_with_csrf_token():
    """Trang lớn, chỉ khác một câu và có token CSRF đổi mỗi lần (giống DVWA sqli_blind)."""
    import itertools

    from scanner.injection import InjectionPoint

    counter = itertools.count()
    filler = "<p>" + "nội dung cố định " * 400 + "</p>"

    class Fake(SqlInjectionCheck):
        def _fetch(self, point, value):
            ok = value == "1" or "'1'='1" in value or "'5'='5" in value
            msg = "User ID exists in the database." if ok else "User ID is MISSING from the database."
            token = f"{next(counter):032x}"
            return f"<html>{filler}<pre>{msg}</pre><input type='hidden' name='user_token' value='{token}'>{filler}</html>"

    assert Fake()._test_point(InjectionPoint("GET", "http://x/blind/", "id", {"id": "1"})) is not None


def test_sqli_boolean_no_false_positive_when_page_ignores_input():
    from scanner.injection import InjectionPoint

    class Fake(SqlInjectionCheck):
        def _fetch(self, point, value):
            return "<html>trang tĩnh</html>"

    assert Fake()._test_point(InjectionPoint("GET", "http://x/", "id", {"id": "1"})) is None


def test_listing_regex_recognizes_express_serve_index():
    """Juice Shop (/ftp) dùng serve-index của Express: tiêu đề "listing directory /ftp"."""
    from scanner.checks.exposed_files import COMMON_DIRS, LISTING_RE

    assert LISTING_RE.search("<html><head><title>listing directory /ftp</title></head>")
    assert not LISTING_RE.search("<title>Trang chủ</title>")
    assert "ftp/" in COMMON_DIRS
