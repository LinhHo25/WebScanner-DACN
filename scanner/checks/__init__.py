"""Đăng ký các plugin kiểm tra.

Tuần 6–7 sẽ thêm: sqli (SQL Injection), xss, exposed_files (lộ file/thư mục nhạy cảm).
"""

from .base import BaseCheck
from .headers import SecurityHeadersCheck


def default_checks() -> list[BaseCheck]:
    return [SecurityHeadersCheck()]


__all__ = ["BaseCheck", "SecurityHeadersCheck", "default_checks"]
