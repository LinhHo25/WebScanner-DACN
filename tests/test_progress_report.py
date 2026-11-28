"""Kiểm thử callback tiến trình của Engine, xóa lần quét và xuất báo cáo HTML/PDF."""

import io

import pypdf
import pytest

from scanner.cli import main
from scanner.engine import Engine, ScanResult
from scanner.http_client import HttpClient
from scanner.models import Finding, Severity
from scanner.report import build_context, render_html, render_pdf, write_report
from scanner.storage import ScanStore

XSS_EVIDENCE = '<script>alert("pwned")</script><img src=x onerror=alert(1)>'


# ---------------- tiến trình ----------------
def test_engine_progress_events(lab_server):
    events = []
    engine = Engine(HttpClient(timeout=3), max_depth=1, on_progress=lambda *a: events.append(a))
    result = engine.scan(lab_server + "/")
    stages = [e[0] for e in events]
    assert stages[0] == "crawl" and stages[-1] == "done"
    crawl_done = [e[1] for e in events if e[0] == "crawl"]
    assert crawl_done == sorted(crawl_done) and crawl_done[-1] == len(result.pages)
    starts = [e[3] for e in events if e[3].startswith("Bắt đầu plugin")]
    ends = [e[3] for e in events if e[3].startswith("Xong plugin")]
    assert len(starts) == len(ends) == len(engine.checks)
    check_done = [e[1] for e in events if e[0] == "check"]
    assert check_done[-1] == len(engine.checks)


def test_engine_progress_callback_error_does_not_break_scan(lab_server):
    def boom(*_):
        raise RuntimeError("callback hỏng")

    result = Engine(HttpClient(timeout=3), max_depth=0, on_progress=boom).scan(lab_server + "/")
    assert result.pages


# ---------------- storage ----------------
def test_store_delete_scan_and_checks_config(lab_server, tmp_path):
    result = Engine(HttpClient(timeout=3), max_depth=1).scan(lab_server + "/")
    with ScanStore(tmp_path / "d.db") as store:
        a = store.save(result, 1, 50, ["headers"], {"delay": 0.5})
        b = store.save(result, 1, 50)
        saved = store.get_scan(a)
        assert saved["checks"] == "headers" and saved["config"] == {"delay": 0.5}
        assert store.delete_scan(a) is True
        assert store.get_scan(a) is None
        assert store.delete_scan(a) is False
        # xóa dây chuyền: không còn trang/phát hiện mồ côi của lần quét đã xóa
        orphans = store.con.execute(
            "SELECT (SELECT COUNT(*) FROM pages WHERE scan_id=?) + (SELECT COUNT(*) FROM findings WHERE scan_id=?)",
            (a, a)).fetchone()[0]
        assert orphans == 0
        assert store.get_scan(b) is not None  # lần quét khác không bị ảnh hưởng


def test_store_migrates_old_database(tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, started_at TEXT NOT NULL,"
        " finished_at TEXT, status TEXT NOT NULL DEFAULT 'running', max_depth INTEGER NOT NULL DEFAULT 2,"
        " max_pages INTEGER NOT NULL DEFAULT 50);"
        "INSERT INTO scans(target, started_at, status) VALUES ('http://127.0.0.1/', '2026-01-01T00:00:00', 'done');")
    con.commit()
    con.close()
    with ScanStore(path) as store:
        scan = store.get_scan(1)
    assert scan["checks"] == "" and scan["config"] == {}


# ---------------- báo cáo ----------------
def _result_with_xss() -> ScanResult:
    from datetime import datetime

    f = Finding("xss-reflected", "http://127.0.0.1/x?q=1", "q", Severity.MEDIUM, XSS_EVIDENCE,
                "Phản chiếu không mã hóa", "Mã hóa đầu ra")
    return ScanResult("http://127.0.0.1/", datetime.now(), datetime.now(), findings=[f])


def test_report_escapes_script_in_evidence():
    html = render_html(_result_with_xss())
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert(&#34;pwned&#34;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_report_escapes_hostile_target_and_param():
    from datetime import datetime

    f = Finding("xss-reflected", "http://127.0.0.1/", "<b>p</b>", Severity.LOW, "e", "d", "r")
    res = ScanResult("http://127.0.0.1/?<script>1</script>", datetime.now(), datetime.now(), findings=[f])
    html = render_html(res)
    assert "<script>1</script>" not in html and "<b>p</b>" not in html


def test_report_context_groups_and_counts(mini_lab_url, tmp_path):
    result = Engine(HttpClient(timeout=3), max_depth=2).scan(mini_lab_url + "/")
    ctx = build_context(result, ["headers", "sqli"])
    assert dict(ctx["severity_counts"]).get("HIGH", 0) >= 1
    assert sum(n for _, n in ctx["severity_counts"]) == ctx["total_findings"] == len(result.findings)
    # nhóm có mức cao nhất đứng đầu
    ranks = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    tops = [ranks[g["top_severity"]] for g in ctx["groups"]]
    assert tops == sorted(tops, reverse=True)
    html = render_html(result, ["headers", "sqli"])
    assert "headers, sqli" in html and "SQL Injection" in html and "lab tự dựng" in html


def test_report_from_saved_scan_and_pdf_vietnamese(mini_lab_url, tmp_path):
    result = Engine(HttpClient(timeout=3), max_depth=1).scan(mini_lab_url + "/")
    with ScanStore(tmp_path / "r.db") as store:
        saved = store.get_scan(store.save(result, 1, 50, ["headers"], {"delay": 0, "max_requests": 400}))
    html = render_html(saved)
    assert "#1" in html and "tối đa 400 request" in html
    pdf = render_pdf(saved)
    assert pdf.startswith(b"%PDF")
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(pdf)).pages)
    assert "Báo cáo dò quét lỗ hổng website" in text  # dấu tiếng Việt hiển thị đúng
    assert "Tổng quan kết quả" in text


def test_write_report_by_extension(tmp_path):
    res = _result_with_xss()
    h = write_report(res, tmp_path / "a.html")
    p = write_report(res, tmp_path / "a.pdf")
    assert h.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert p.read_bytes().startswith(b"%PDF")
    with pytest.raises(ValueError):
        write_report(res, tmp_path / "a.txt")


def test_cli_report_command_and_scan_report_option(lab_server, tmp_path, capsys):
    db = str(tmp_path / "c.db")
    out_html = tmp_path / "scan.html"
    assert main(["scan", lab_server + "/", "--max-depth", "1", "--timeout", "3", "--db", db,
                 "--checks", "headers", "--report", str(out_html)]) == 0
    assert "headers" in out_html.read_text(encoding="utf-8")
    capsys.readouterr()

    out_pdf = tmp_path / "scan.pdf"
    assert main(["report", "1", "--db", db, "-o", str(out_pdf)]) == 0
    assert out_pdf.read_bytes().startswith(b"%PDF")
    assert main(["report", "1", "--db", db, "--format", "html", "-o", str(tmp_path / "x.pdf")]) == 0
    assert (tmp_path / "x.html").exists()
    assert main(["report", "99", "--db", db, "-o", str(tmp_path / "n.html")]) == 1
    assert main(["scan", lab_server + "/", "--report", str(tmp_path / "bad.txt"), "--no-save"]) == 2
