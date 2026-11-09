"""Kiểm tra phạm vi: chỉ cho phép quét localhost hoặc địa chỉ mạng nội bộ (lab).

Đây là chốt chặn an toàn của đề tài: công cụ từ chối mục tiêu là địa chỉ công cộng.
Hostname khác "localhost" không được phân giải DNS ở đây, nên bị từ chối;
hãy dùng địa chỉ IP của máy lab (ví dụ 192.168.x.x).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


def is_lab_target(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    host = parts.hostname.lower()
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private
