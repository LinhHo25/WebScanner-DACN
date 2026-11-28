"""Giao diện chung cho các plugin kiểm tra.

Mỗi nhóm lỗ hổng là một lớp con của BaseCheck, nằm trong file riêng,
nên hai người có thể làm song song mà không đụng code của nhau.

- BaseCheck:   plugin thụ động, chỉ phân tích các trang crawler đã tải (ví dụ `headers`).
- ActiveCheck: plugin chủ động, tự gửi thêm request qua HttpClient mà Engine gắn vào
  bằng `bind(client)`; có hạn mức số request (`max_requests`) để lần quét không phình ra.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

import requests

from ..http_client import HttpClient
from ..models import Finding, Page

DEFAULT_MAX_REQUESTS = 400


class BaseCheck(ABC):
    name: str = "base"  # tên ngắn, dùng để log và chọn plugin từ CLI
    client: HttpClient | None = None
    exclude: list = []  # regex đã biên dịch (--exclude); Engine gán vào trước khi chạy

    def bind(self, client: HttpClient) -> None:
        """Engine gọi trước `run` để đưa HttpClient dùng chung vào plugin."""
        self.client = client

    @abstractmethod
    def run(self, target: str, pages: list[Page]) -> list[Finding]:
        """Phân tích các trang đã crawl của `target` và trả về danh sách phát hiện."""


class ActiveCheck(BaseCheck):
    """Plugin có gửi request thăm dò; mọi request đều đi qua `send` để tính hạn mức."""

    def __init__(self, max_requests: int = DEFAULT_MAX_REQUESTS) -> None:
        self.max_requests = max_requests
        self.used = 0

    def bind(self, client: HttpClient) -> None:
        super().bind(client)
        self.used = 0  # mỗi lần quét tính hạn mức lại từ đầu

    @property
    def exhausted(self) -> bool:
        return self.used >= self.max_requests

    def send(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
    ) -> requests.Response | None:
        """Gửi request; trả về None khi hết hạn mức hoặc lỗi mạng."""
        if self.client is None:
            raise RuntimeError(f"Plugin {self.name} chưa được bind(client)")
        if self.exhausted:
            return None
        self.used += 1
        return self.client.request(method, url, params=params, data=data)
