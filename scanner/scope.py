"""Kiểm tra phạm vi: chỉ cho phép quét localhost hoặc địa chỉ mạng nội bộ (lab).

Đây là chốt chặn an toàn của đề tài: công cụ từ chối mục tiêu là địa chỉ công cộng.
Hostname khác "localhost" không được phân giải DNS ở đây, nên bị từ chối;
hãy dùng địa chỉ IP của máy lab (ví dụ 192.168.x.x).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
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


def compile_exclude(patterns: Iterable[str] | None) -> list[re.Pattern]:
    """Biên dịch các regex của --exclude; ném ValueError (tiếng Việt) nếu regex sai."""
    out: list[re.Pattern] = []
    for pat in patterns or []:
        pat = (pat or "").strip()
        if not pat:
            continue
        try:
            out.append(re.compile(pat, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(f"Regex loại trừ không hợp lệ {pat!r}: {exc}") from exc
    return out


def is_excluded(url: str, exclude: Iterable[re.Pattern] | None) -> bool:
    """True nếu URL (đường dẫn + query) khớp một regex loại trừ (tìm kiếm, không cần khớp toàn chuỗi)."""
    if not exclude:
        return False
    parts = urlsplit(url)
    text = parts.path + ("?" + parts.query if parts.query else "")
    return any(p.search(text) for p in exclude)


# Hành động có thể gây tác dụng phụ: tuyệt đối không gửi payload vào đây (cũng không đưa vào danh sách
# endpoint tìm thấy trong JavaScript). Đặt ở đây để crawler và injection cùng dùng, tránh import vòng.
DANGEROUS_ACTION_RE = re.compile(
    r"log[-_ ]?out|sign[-_ ]?out|delete|remove|destroy|\bdrop\b|reset|passw|change[-_ ]?pass|"
    r"unsubscribe|deactivate|\bdel\b",
    re.IGNORECASE,
)
