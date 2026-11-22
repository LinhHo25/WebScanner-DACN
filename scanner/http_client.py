"""Lớp bao quanh requests.Session: timeout, User-Agent cố định và giới hạn tốc độ."""

from __future__ import annotations

import logging
import time

import requests

from . import USER_AGENT

log = logging.getLogger(__name__)


class HttpClient:
    def __init__(
        self,
        timeout: float = 10.0,
        delay: float = 0.0,
        user_agent: str = USER_AGENT,
        headers: dict[str, str] | None = None,
    ) -> None:
        """
        timeout: số giây chờ tối đa cho mỗi request.
        delay:   khoảng nghỉ tối thiểu (giây) giữa hai request liên tiếp (0 = không giới hạn).
        headers: header bổ sung, ví dụ {"Cookie": "PHPSESSID=...; security=low"}.
        """
        self.timeout = timeout
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        if headers:
            self.session.headers.update(headers)
        self.request_count = 0
        self.last_error = ""
        self._last_request_at: float | None = None

    def _throttle(self) -> None:
        if self.delay > 0 and self._last_request_at is not None:
            wait = self.delay - (time.monotonic() - self._last_request_at)
            if wait > 0:
                time.sleep(wait)

    def request(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
    ) -> requests.Response | None:
        """Gửi một request; trả về None nếu lỗi mạng/timeout (lý do nằm trong last_error).

        params: query string (GET); data: thân form x-www-form-urlencoded (POST).
        """
        method = method.upper()
        self._throttle()
        try:
            resp = self.session.request(
                method, url, params=params, data=data, timeout=self.timeout, allow_redirects=True
            )
        except requests.RequestException as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            log.warning("%s %s thất bại: %s", method, url, self.last_error)
            return None
        finally:
            self._last_request_at = time.monotonic()
            self.request_count += 1
        return resp

    def get(self, url: str, params: dict[str, str] | None = None) -> requests.Response | None:
        """GET một URL (xem `request`)."""
        return self.request("GET", url, params=params)

    def post(self, url: str, data: dict[str, str] | None = None) -> requests.Response | None:
        """POST form tới một URL (xem `request`)."""
        return self.request("POST", url, data=data)
