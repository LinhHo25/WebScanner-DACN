"""Kiểm thử Web UI bằng Flask test client (quét thật vào mini lab chạy cục bộ)."""

import re
import time

import pytest

from scanner.models import Finding, Severity
from scanner.storage import ScanStore
from scanner.web import create_app

XSS = '<script>alert("web-xss")</script>'


@pytest.fixture
def app(tmp_path):
    return create_app(db_path=str(tmp_path / "web.db"), secret_key="test")


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client) -> str:
    html = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def scan_form(client, target, **over):
    data = {"csrf_token": csrf(client), "target": target, "max_depth": "2", "max_pages": "30",
            "delay": "0", "max_requests": "200", "cookie": "",
            "check_headers": "1", "check_sqli": "1", "check_xss": "1", "check_exposed_files": "1"}
    data.update(over)
    return client.post("/scan", data={k: v for k, v in data.items() if v is not None})


def wait_done(client, job_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        d = client.get(f"/jobs/{job_id}/status").get_json()
        if d["status"] != "running":
            return d
        time.sleep(0.2)
    raise AssertionError("quét quá lâu")


def test_index_has_all_checks_and_binds_localhost(client):
    html = client.get("/").get_data(as_text=True)
    for name in ("headers", "sqli", "xss", "exposed_files"):
        assert f'name="check_{name}"' in html
    import scanner.web.__main__ as m
    assert m.HOST == "127.0.0.1"


def test_form_refuses_public_target(client):
    resp = scan_form(client, "http://example.com/")
    assert resp.status_code == 400
    assert "Từ chối" in resp.get_data(as_text=True)
    assert client.application.extensions["jobs"].running() is None


@pytest.mark.parametrize("over", [
    {"max_depth": "99"}, {"max_pages": "abc"}, {"delay": "-1"}, {"max_requests": "0"},
])
def test_form_validates_numbers(client, over, mini_lab_url):
    assert scan_form(client, mini_lab_url + "/", **over).status_code == 400


def test_form_requires_a_check(client, mini_lab_url):
    resp = scan_form(client, mini_lab_url + "/", check_headers=None, check_sqli=None,
                     check_xss=None, check_exposed_files=None)
    assert resp.status_code == 400 and "ít nhất một plugin" in resp.get_data(as_text=True)


def test_csrf_required(client, mini_lab_url):
    assert client.post("/scan", data={"target": mini_lab_url + "/"}).status_code == 400
    assert client.post("/scans/1/delete", data={}).status_code == 400


def test_security_headers(client):
    r = client.get("/")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"


def test_full_flow_scan_results_history_reports_delete(client, mini_lab_url):
    resp = scan_form(client, mini_lab_url + "/")
    assert resp.status_code == 302
    job_id = resp.headers["Location"].rsplit("/", 1)[1]

    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200 and "progress.js" in page.get_data(as_text=True)

    status = wait_done(client, job_id)
    assert status["status"] == "done" and status["percent"] == 100
    assert status["scan_id"] and status["results_url"] == f"/scans/{status['scan_id']}"
    assert any("Bắt đầu plugin sqli" in line for line in status["logs"])
    # đọc log tăng dần theo since
    again = client.get(f"/jobs/{job_id}/status?since={status['log_total']}").get_json()
    assert again["logs"] == []

    sid = status["scan_id"]
    res = client.get(f"/scans/{sid}").get_data(as_text=True)
    assert "sql-injection" in res or "SQL Injection" in res
    assert "Tải báo cáo PDF" in res and 'id="f-sev"' in res
    assert "/guestbook" in res  # trang đã crawl

    hist = client.get("/scans").get_data(as_text=True)
    assert f"#{sid}" in hist and mini_lab_url in hist

    html = client.get(f"/scans/{sid}/report.html")
    assert html.status_code == 200 and html.mimetype == "text/html"
    assert "attachment" in html.headers["Content-Disposition"]
    pdf = client.get(f"/scans/{sid}/report.pdf")
    assert pdf.status_code == 200 and pdf.mimetype == "application/pdf"
    assert pdf.data.startswith(b"%PDF")

    # xóa
    d = client.post(f"/scans/{sid}/delete", data={"csrf_token": csrf(client)}, follow_redirects=True)
    assert d.status_code == 200
    assert client.get(f"/scans/{sid}").status_code == 404
    assert f"#{sid}" not in client.get("/scans").get_data(as_text=True).replace("Đã xóa lần quét #" + str(sid), "")


def test_cookie_not_stored_in_db(client, mini_lab_url, app):
    resp = scan_form(client, mini_lab_url + "/", cookie="SECRETCOOKIE=abc", check_sqli=None,
                     check_xss=None, check_exposed_files=None, max_depth="0")
    job_id = resp.headers["Location"].rsplit("/", 1)[1]
    sid = wait_done(client, job_id)["scan_id"]
    with ScanStore(app.config["DB_PATH"]) as s:
        assert "SECRETCOOKIE" not in str(s.get_scan(sid))


def test_unreachable_target_reports_failure(client):
    resp = scan_form(client, "http://127.0.0.1:1/", max_depth="0")
    job_id = resp.headers["Location"].rsplit("/", 1)[1]
    d = wait_done(client, job_id)
    assert d["status"] == "failed" and d["error"]


def test_xss_evidence_is_escaped_in_pages_and_report(client, app):
    from datetime import datetime
    from scanner.engine import ScanResult

    res = ScanResult("http://127.0.0.1/", datetime.now(), datetime.now(), findings=[
        Finding("xss-reflected", "http://127.0.0.1/?q=1", "q", Severity.HIGH, XSS,
                f"mô tả {XSS}", "khuyến nghị")])
    from scanner.models import Page
    res.pages.append(Page("http://127.0.0.1/", 200, 0))
    with ScanStore(app.config["DB_PATH"]) as s:
        sid = s.save(res, 1, 10, ["xss"])
    for url in (f"/scans/{sid}", f"/scans/{sid}/report.html"):
        body = client.get(url).get_data(as_text=True)
        assert XSS not in body, url
        assert "&lt;script&gt;alert(&#34;web-xss&#34;)&lt;/script&gt;" in body, url
    # trang kết quả chỉ nạp script từ /static (không có script nội tuyến)
    page = client.get(f"/scans/{sid}").get_data(as_text=True)
    assert re.findall(r"<script(?![^>]*\bsrc=)", page) == []


def test_unknown_ids_404(client):
    assert client.get("/scans/999").status_code == 404
    assert client.get("/jobs/nope").status_code == 404
    assert client.get("/jobs/nope/status").status_code == 404


def test_job_final_fields_are_set_before_status_changes(tmp_path, monkeypatch):
    """Nguyên nhân kiểm thử chập chờn: _run đổi status sang failed/done rồi mới gán error/percent,
    nên request thăm dò chen vào giữa đọc được status cuối nhưng error rỗng. Kiểm tra thứ tự gán."""
    from scanner.web import jobs as jobs_mod

    order: list[str] = []

    class RecordingJob(jobs_mod.Job):
        def __setattr__(self, name, value):
            if name in ("status", "error", "percent", "message") and "params" in self.__dict__:
                order.append(f"{name}={value if name == 'status' else ''}")
            super().__setattr__(name, value)

    monkeypatch.setattr(jobs_mod, "Job", RecordingJob)
    mgr = jobs_mod.JobManager(str(tmp_path / "t.db"))
    job = mgr.start(jobs_mod.ScanParams(target="http://127.0.0.1:1/", max_depth=0, timeout=1,
                                        checks=["headers"]), background=False)
    assert job.status == "failed" and job.error
    final = [i for i, o in enumerate(order) if o.startswith("status=failed")]
    assert final and order.index("error=") < final[-1]
    assert order.index("percent=") < final[-1] and order.index("message=") < final[-1]
