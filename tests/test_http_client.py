from types import SimpleNamespace

import pytest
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


class FakeClock:
    """Đồng hồ giả: sleep chỉ cộng thời gian ảo, nên kiểm thử không phụ thuộc tốc độ máy/timer Windows."""

    def __init__(self):
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def test_rate_limit_enforces_delay(lab_server, monkeypatch):
    clock = FakeClock()
    # chỉ thay biến time TRONG scanner.http_client (không đụng module time toàn cục mà requests/urllib3 dùng)
    monkeypatch.setattr("scanner.http_client.time", SimpleNamespace(monotonic=clock.monotonic, sleep=clock.sleep))
    client = HttpClient(delay=0.3)
    for _ in range(3):
        client.get(lab_server + "/about")
    # request đầu không phải chờ; hai request sau mỗi lần phải nghỉ đủ 0.3s (đồng hồ ảo đứng yên)
    assert clock.sleeps == pytest.approx([0.3, 0.3])
    assert client.request_count == 3


def test_no_delay_by_default(lab_server, monkeypatch):
    clock = FakeClock()
    # chỉ thay biến time TRONG scanner.http_client (không đụng module time toàn cục mà requests/urllib3 dùng)
    monkeypatch.setattr("scanner.http_client.time", SimpleNamespace(monotonic=clock.monotonic, sleep=clock.sleep))
    client = HttpClient()
    for _ in range(3):
        client.get(lab_server + "/about")
    assert clock.sleeps == []  # không bao giờ ngủ khi delay = 0


def test_timeout_returns_none_and_records_error(lab_server):
    client = HttpClient(timeout=0.3)
    assert client.get(lab_server + "/slow") is None
    assert "Timeout" in client.last_error


def test_connection_refused_returns_none():
    client = HttpClient(timeout=1)
    assert client.get("http://127.0.0.1:1/") is None
    assert client.last_error
