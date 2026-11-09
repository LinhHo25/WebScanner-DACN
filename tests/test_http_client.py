import time

from conftest import LabHandler

from scanner import USER_AGENT
from scanner.http_client import HttpClient


def test_user_agent_is_fixed_and_has_no_email(lab_server):
    HttpClient().get(lab_server + "/about")
    assert LabHandler.user_agents == ["WebScanner-DACN/0.1"]
    assert USER_AGENT == "WebScanner-DACN/0.1"
    assert "@" not in USER_AGENT


def test_extra_headers_are_sent(lab_server):
    client = HttpClient(headers={"X-Test": "1"})
    resp = client.get(lab_server + "/about")
    assert resp.request.headers["X-Test"] == "1"


def test_rate_limit_enforces_delay(lab_server):
    client = HttpClient(delay=0.3)
    start = time.monotonic()
    for _ in range(3):
        client.get(lab_server + "/about")
    # 2 khoảng nghỉ 0.3s giữa 3 request; chừa 50ms vì độ phân giải timer của Windows
    assert time.monotonic() - start >= 0.55
    assert client.request_count == 3


def test_no_delay_by_default(lab_server):
    client = HttpClient()
    start = time.monotonic()
    for _ in range(3):
        client.get(lab_server + "/about")
    assert time.monotonic() - start < 0.5


def test_timeout_returns_none_and_records_error(lab_server):
    client = HttpClient(timeout=0.3)
    assert client.get(lab_server + "/slow") is None
    assert "Timeout" in client.last_error


def test_connection_refused_returns_none():
    client = HttpClient(timeout=1)
    assert client.get("http://127.0.0.1:1/") is None
    assert client.last_error
