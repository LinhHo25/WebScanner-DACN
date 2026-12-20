"""Gộp các cảnh báo (finding) cùng một vấn đề để HIỂN THỊ (Web UI, báo cáo HTML/PDF, CLI).

Chỉ là bước trình bày: plugin, engine, finding thô, CSDL và JSON xuất ra đều giữ nguyên, nên các số liệu
dùng để chấm điểm thực nghiệm không đổi. Dữ liệu vào là finding dạng dict (`Finding.to_dict()` hoặc
dòng đọc từ CSDL), vì vậy các lần quét cũ trong CSDL cũng gộp được.

Khóa gộp: origin + loại + tham số/header + mức độ, cộng thêm:
  - với loại lỗi "cấu hình toàn site" (thiếu header, cờ cookie): mô tả của cảnh báo, để các cờ cookie khác
    nhau (Secure / SameSite cùng mức LOW) không bị trộn; URL KHÔNG nằm trong khóa nên cùng một header
    thiếu trên 35 trang chỉ là một vấn đề;
  - với mọi loại còn lại (SQLi, XSS, file lộ, directory listing, robots.txt, loại lạ): đường dẫn (path)
    của URL, nên hai file lộ khác nhau, hai thư mục listing khác nhau, hay SQLi/XSS ở hai path khác nhau
    luôn là các vấn đề riêng.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Loại cảnh báo mà cùng một lỗi cấu hình lặp lại ở nhiều trang của một origin
SITEWIDE_TYPES = frozenset({"missing-security-header", "insecure-cookie"})

_COOKIE_FLAG_RE = re.compile(r"thiếu thuộc tính (\w+)")


def _sev_index(sev: str) -> int:
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def origin_of(url: str) -> str:
    parts = urlsplit(url or "")
    return f"{parts.scheme}://{parts.netloc}".lower() if parts.netloc else ""


def group_key(f: dict) -> tuple:
    origin = origin_of(f.get("url", ""))
    base = (origin, f["type"], f.get("param", ""), f["severity"])
    if f["type"] in SITEWIDE_TYPES:
        return base + ("", f.get("description", ""))
    return base + (urlsplit(f.get("url", "")).path, "")


def _distinct(values) -> list[str]:
    return list(dict.fromkeys(v for v in values if v))


def group_findings(findings) -> list[dict]:
    """Gộp danh sách finding (dict) thành danh sách vấn đề, nặng nhất trước.

    Mỗi vấn đề là dict: key, origin, type, param, severity, detail (nhãn phụ, ví dụ cờ cookie bị thiếu),
    count, findings (các cảnh báo, sắp theo URL), urls, descriptions, recommendations (các giá trị phân biệt),
    common_evidence (bằng chứng chung nếu mọi cảnh báo giống nhau, ngược lại None).
    """
    buckets: dict[tuple, list[dict]] = {}
    for f in findings:
        buckets.setdefault(group_key(f), []).append(f)
    groups = []
    for key, items in buckets.items():
        items = sorted(items, key=lambda f: (f.get("url", ""), f.get("evidence", "")))
        first = items[0]
        evidences = _distinct(f.get("evidence", "") for f in items)
        detail = ""
        if first["type"] == "insecure-cookie":
            m = _COOKIE_FLAG_RE.search(first.get("evidence", ""))
            detail = m.group(1) if m else ""
        groups.append({
            "key": key,
            "origin": key[0],
            "type": first["type"],
            "param": first.get("param", ""),
            "severity": first["severity"],
            "detail": detail,
            "count": len(items),
            "findings": items,
            "urls": _distinct(f.get("url", "") for f in items),
            "descriptions": _distinct(f.get("description", "") for f in items),
            "recommendations": _distinct(f.get("recommendation", "") for f in items),
            "common_evidence": evidences[0] if len(evidences) == 1 and all(f.get("evidence") for f in items) else None,
        })
    groups.sort(key=lambda g: (_sev_index(g["severity"]), g["type"], g["param"], g["origin"], g["key"][4]))
    return groups
