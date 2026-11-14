import dataclasses
import io
import sqlite3
from pathlib import Path

from scanner.__main__ import main, print_result
from scanner.checks.base import BaseCheck
from scanner.engine import Engine
from scanner.http_client import HttpClient
from scanner.models import Finding, Page, Severity
from scanner.scope import is_lab_target


class FakeCheck(BaseCheck):
    name = "fake"

    def __init__(self, severity=Severity.LOW):
        self.severity = severity

    def run(self, target, pages):
        return [Finding("fake", p.url, "", self.severity, "e", "d", "r") for p in pages[:1]]


class BoomCheck(BaseCheck):
    name = "boom"

    def run(self, target, pages):
        raise RuntimeError("hỏng")


def test_engine_runs_crawler_and_default_checks(lab_server):
    result = Engine(HttpClient(timeout=3), max_depth=1).scan(lab_server + "/")
    assert len(result.pages) == 4
    assert result.errors == []
    types = {f.type for f in result.findings}
    assert types == {"missing-security-header", "insecure-cookie"}
    # /secure đầy đủ cờ -> không có phát hiện nào cho URL đó
    assert all(not f.url.endswith("/secure") for f in result.findings)
    assert result.finished_at >= result.started_at


def test_findings_sorted_by_severity_desc(lab_server):
    result = Engine(HttpClient(timeout=3), max_depth=1).scan(lab_server + "/")
    ranks = [f.severity.rank for f in result.findings]
    assert ranks == sorted(ranks, reverse=True)


def test_failing_plugin_does_not_break_scan(lab_server):
    result = Engine(HttpClient(timeout=3), checks=[BoomCheck(), FakeCheck()], max_depth=0).scan(lab_server + "/")
    assert [f.type for f in result.findings] == ["fake"]
    assert len(result.errors) == 1 and "boom" in result.errors[0]


def test_postprocessor_hook_is_applied_after_checks(lab_server):
    seen = []

    def downgrade(findings):
        seen.append(len(findings))
        return [dataclasses.replace(f, severity=Severity.INFO) for f in findings]

    result = Engine(
        HttpClient(timeout=3), checks=[FakeCheck(Severity.HIGH)], max_depth=0, postprocessors=[downgrade]
    ).scan(lab_server + "/")
    assert seen == [1]
    assert result.findings[0].severity is Severity.INFO


def test_unreachable_target_reports_error():
    result = Engine(HttpClient(timeout=1)).scan("http://127.0.0.1:1/")
    assert result.pages == [] and result.errors


def test_finding_to_dict_serialises_severity():
    f = Finding("t", "u", "p", Severity.HIGH, "e", "d", "r")
    assert f.to_dict()["severity"] == "HIGH"
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank


def test_page_is_html_property():
    assert Page("u", 200, 0, "text/html; charset=utf-8").is_html
    assert not Page("u", 200, 0, "application/json").is_html


def test_scope_guard():
    assert is_lab_target("http://localhost:8081/")
    assert is_lab_target("http://127.0.0.1:3000")
    assert is_lab_target("http://192.168.1.10/")
    assert is_lab_target("http://10.0.0.5/")
    assert is_lab_target("http://[::1]:8000/")
    assert not is_lab_target("http://example.com/")
    assert not is_lab_target("http://8.8.8.8/")
    assert not is_lab_target("ftp://localhost/")
    assert not is_lab_target("localhost")


def test_cli_refuses_public_target(capsys):
    assert main(["http://example.com/"]) == 2
    assert "Từ chối" in capsys.readouterr().err


def test_cli_prints_pages_forms_and_findings(lab_server, capsys):
    assert main([lab_server + "/", "--max-depth", "1", "--timeout", "3", "--no-save"]) == 0
    out = capsys.readouterr().out
    assert "== Trang đã crawl (4) ==" in out
    assert "== Form (3) ==" in out
    assert "POST " + lab_server + "/login" in out
    assert "missing-security-header" in out and "insecure-cookie" in out


def test_cli_exit_code_1_when_nothing_crawled(capsys):
    assert main(["http://127.0.0.1:1/", "--timeout", "1", "--no-save"]) == 1


def test_print_result_writes_to_given_stream(lab_server):
    result = Engine(HttpClient(timeout=3), max_depth=0).scan(lab_server + "/")
    buf = io.StringIO()
    print_result(result, out=buf)
    assert "Mục tiêu:" in buf.getvalue()


def test_schema_sql_is_valid_and_enforces_constraints():
    schema = (Path(__file__).parent.parent / "db" / "schema.sql").read_text(encoding="utf-8")
    con = sqlite3.connect(":memory:")
    con.executescript(schema)
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    assert tables == {"scans", "pages", "forms", "findings"}

    con.execute("INSERT INTO scans(target, started_at) VALUES ('http://localhost', '2026-11-09T10:00:00')")
    con.execute("INSERT INTO pages(scan_id, url, status_code) VALUES (1, 'http://localhost/', 200)")
    con.execute("INSERT INTO forms(page_id, action, method) VALUES (1, 'http://localhost/s', 'GET')")
    con.execute(
        "INSERT INTO findings(scan_id, page_id, type, url, severity) VALUES (1, 1, 't', 'http://localhost/', 'LOW')"
    )
    try:
        con.execute("INSERT INTO findings(scan_id, type, url, severity) VALUES (1, 't', 'u', 'BAD')")
        raise AssertionError("severity không hợp lệ phải bị từ chối")
    except sqlite3.IntegrityError:
        pass
    try:
        con.execute("INSERT INTO pages(scan_id, url, status_code) VALUES (99, 'x', 200)")
        raise AssertionError("khóa ngoại sai phải bị từ chối")
    except sqlite3.IntegrityError:
        pass
    con.execute("DELETE FROM scans WHERE id = 1")  # xóa lan truyền
    for t in ("pages", "forms", "findings"):
        assert con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] == 0
