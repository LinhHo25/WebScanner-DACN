"""Kiểm thử hàm gộp cảnh báo thành vấn đề (chỉ ở tầng hiển thị) và việc hiển thị nhóm."""

import re
from datetime import datetime

import pytest

from scanner.cli import print_issues
from scanner.engine import ScanResult
from scanner.grouping import group_findings
from scanner.models import Finding, Page, Severity
from scanner.report import render_html, render_pdf
from scanner.storage import ScanStore
from scanner.web import create_app

XSS = '<script>alert("grp")</script>'
H = "missing-security-header"


@pytest.fixture
def app(tmp_path):
    return create_app(db_path=str(tmp_path / "grp.db"), secret_key="test")


@pytest.fixture
def client(app):
    return app.test_client()


def f(type_, url, param="", sev="MEDIUM", ev="e", desc="d", rec="r"):
    return {"type": type_, "url": url, "param": param, "severity": sev, "evidence": ev,
            "description": desc, "recommendation": rec}


def test_same_header_missing_on_many_pages_is_one_issue():
    fs = [f(H, f"http://a.test/p{i}", "Content-Security-Policy", desc="csp") for i in range(35)]
    groups = group_findings(fs)
    assert len(groups) == 1 and groups[0]["count"] == 35
    assert groups[0]["findings"][0]["url"] == "http://a.test/p0"
    assert len(groups[0]["urls"]) == 35


def test_different_headers_origins_and_severities_stay_separate():
    fs = [f(H, "http://a.test/1", "Content-Security-Policy", desc="csp"),
          f(H, "http://a.test/1", "Strict-Transport-Security", desc="hsts"),
          f(H, "http://b.test/1", "Content-Security-Policy", desc="csp"),
          f(H, "http://a.test/1", "Referrer-Policy", sev="LOW", desc="ref"),
          f(H, "http://a.test/2", "Referrer-Policy", sev="INFO", desc="ref")]
    assert len(group_findings(fs)) == 5


def test_cookie_flags_with_same_severity_are_not_merged():
    fs = [f("insecure-cookie", "http://a.test/1", "sid", "LOW", "Set-Cookie thiếu thuộc tính Secure: sid=..", "secure"),
          f("insecure-cookie", "http://a.test/1", "sid", "LOW", "Set-Cookie thiếu thuộc tính SameSite: sid=..", "samesite"),
          f("insecure-cookie", "http://a.test/2", "sid", "LOW", "Set-Cookie thiếu thuộc tính SameSite: sid=..", "samesite")]
    groups = group_findings(fs)
    assert sorted((g["detail"], g["count"]) for g in groups) == [("SameSite", 2), ("Secure", 1)]


def test_real_distinct_issues_are_not_merged():
    fs = [f("exposed-file", "http://a.test/.env", "/.env", "HIGH"),
          f("exposed-file", "http://a.test/.git/HEAD", "/.git/HEAD", "HIGH"),
          f("directory-listing", "http://a.test/files/", "", "MEDIUM"),
          f("directory-listing", "http://a.test/backup/", "", "MEDIUM"),
          f("sql-injection", "http://a.test/item", "id", "HIGH"),
          f("sql-injection", "http://a.test/other", "id", "HIGH"),
          f("xss-reflected", "http://a.test/s?x=1", "q", "MEDIUM"),
          f("xss-reflected", "http://a.test/t", "q", "MEDIUM")]
    assert len(group_findings(fs)) == 8


def test_same_sqli_point_found_twice_is_one_issue_and_query_string_ignored():
    fs = [f("xss-reflected", "http://a.test/s?x=1", "q"), f("xss-reflected", "http://a.test/s?x=2", "q")]
    groups = group_findings(fs)
    assert len(groups) == 1 and groups[0]["count"] == 2


def test_order_severity_first_and_input_untouched():
    fs = [f(H, "http://a.test/", "Referrer-Policy", "LOW"),
          f("sql-injection", "http://a.test/i", "id", "HIGH"),
          f("robots-txt", "http://a.test/robots.txt", "", "INFO"),
          f("critical-x", "http://a.test/z", "", "CRITICAL"),
          f(H, "http://a.test/", "Content-Security-Policy", "MEDIUM")]
    before = [dict(x) for x in fs]
    assert [g["severity"] for g in group_findings(fs)] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert fs == before
    assert group_findings([]) == []


def test_common_evidence_only_when_identical():
    same = group_findings([f(H, f"http://a.test/{i}", "X", ev="giống") for i in range(2)])[0]
    diff = group_findings([f(H, f"http://a.test/{i}", "X", ev=f"khác {i}") for i in range(2)])[0]
    assert same["common_evidence"] == "giống" and diff["common_evidence"] is None


def _save(app, findings, pages=None):
    now = datetime.now()
    res = ScanResult("http://127.0.0.1/", now, now, pages or [Page("http://127.0.0.1/", 200, 0)], findings)
    with ScanStore(app.config["DB_PATH"]) as s:
        return s.save(res, 1, 10, ["headers"], {})


def _many(app):
    fs = [Finding(H, f"http://127.0.0.1/p{i}", "Content-Security-Policy", Severity.MEDIUM,
                  "Response không có header Content-Security-Policy", "thiếu CSP", "thêm CSP") for i in range(5)]
    fs += [Finding(H, f"http://127.0.0.1/p{i}", "Referrer-Policy", Severity.LOW, "e", "thiếu RP", "r") for i in range(3)]
    fs.append(Finding("sql-injection", "http://127.0.0.1/i", "id", Severity.HIGH, XSS, "sqli", "r"))
    return _save(app, fs)


def test_web_results_page_shows_one_row_per_issue(client, app):
    sid = _many(client.application)
    html = client.get(f"/scans/{sid}").get_data(as_text=True)
    assert "3 vấn đề, 9 cảnh báo" in html
    tbody = html[html.index('id="findings"'):]
    assert len(re.findall(r'<tr data-sev="', tbody)) == 3
    assert "<details>" in tbody and "<details open" not in tbody  # mặc định đóng
    for i in range(5):
        assert f"http://127.0.0.1/p{i}" in tbody  # URL nằm trong phần mở rộng
    assert 'data-sev="HIGH"' in html and 'data-type="missing-security-header"' in html
    assert XSS not in html and "&lt;script&gt;" in html
    assert re.findall(r"<script(?![^>]*\bsrc=)", html) == []
    # ô thống kê ghi rõ đang đếm vấn đề và cảnh báo
    assert "vấn đề (5 cảnh báo)" in html and "vấn đề (3 cảnh báo)" in html


def test_old_scan_without_changes_still_groups(client, app):
    sid = _many(app)
    with ScanStore(app.config["DB_PATH"]) as s:
        assert len(s.get_scan(sid)["findings"]) == 9  # dữ liệu thô vẫn là 9 cảnh báo


def test_html_report_groups_and_escapes(app):
    sid = _many(app)
    with ScanStore(app.config["DB_PATH"]) as s:
        scan = s.get_scan(sid)
    html = render_html(scan)
    assert "3</b> vấn đề (<b>9</b> cảnh báo)" in html
    assert html.count('<div class="finding">') == 3
    assert "<details open>" in html and "http://127.0.0.1/p4" in html
    assert XSS not in html and "&lt;script&gt;" in html


def test_pdf_report_lists_all_urls_flat_and_builds(app):
    sid = _many(app)
    with ScanStore(app.config["DB_PATH"]) as s:
        scan = s.get_scan(sid)
    html = render_html(scan, pdf=True)
    assert "<details" not in html
    assert all(f"http://127.0.0.1/p{i}" in html for i in range(5))
    assert render_pdf(scan)[:5] == b"%PDF-"


def test_cli_prints_issues_with_first_urls():
    out = []
    fs = [f(H, f"http://a.test/p{i}", "Content-Security-Policy", desc="thiếu CSP") for i in range(10)]
    print_issues(fs, out.append)
    text = "\n".join(out)
    assert "1 vấn đề, 10 cảnh báo" in text and "10 cảnh báo" in text
    assert "http://a.test/p0" in text and "http://a.test/p3" not in text and "và 7 cảnh báo nữa" in text
