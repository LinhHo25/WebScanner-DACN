"""Định dạng chung cho thực nghiệm: chuẩn hóa phát hiện của WebScanner và của OWASP ZAP về cùng một dạng.

Mỗi phát hiện chuẩn hóa là một dict:
    {"class": <lớp lỗ hổng>, "path": <đường dẫn đã chuẩn hóa>, "param": <tham số/tên header>,
     "severity": ..., "name": <tên gốc của công cụ>, "url": <URL gốc>}

Các lớp (class): sqli, xss_reflected, xss_stored, xss_dom, directory_listing, exposed_file, robots_txt,
missing_security_header, insecure_cookie, command_injection, file_inclusion, csrf, other.
"""

from __future__ import annotations

from urllib.parse import urlsplit

# loại phát hiện của WebScanner -> lớp chung
SCANNER_CLASSES = {
    "sql-injection": "sqli",
    "xss-reflected": "xss_reflected",
    "xss-stored": "xss_stored",
    "directory-listing": "directory_listing",
    "exposed-file": "exposed_file",
    "robots-txt": "robots_txt",
    "missing-security-header": "missing_security_header",
    "insecure-cookie": "insecure_cookie",
}

# các lớp mà khớp theo (lớp, tên) chứ không theo URL: cấu hình toàn máy chủ, lặp lại ở mọi trang
ORIGIN_LEVEL = {"missing_security_header", "insecure_cookie"}


def norm_path(url: str) -> str:
    """Chỉ lấy đường dẫn (bỏ host, query, fragment), chữ thường, bỏ '/' cuối (trừ gốc '/')."""
    path = urlsplit(url).path.lower() or "/"
    return path.rstrip("/") or "/"


def norm_params(param: str) -> list[str]:
    return [p.strip() for p in (param or "").replace(";", ",").split(",") if p.strip()]


def from_scanner(finding: dict) -> dict:
    cls = SCANNER_CLASSES.get(finding["type"], "other")
    return {"class": cls, "path": norm_path(finding["url"]), "param": finding.get("param", ""),
            "severity": finding.get("severity", ""), "name": finding["type"], "url": finding["url"]}


def scanner_result_to_common(result: dict, meta: dict) -> dict:
    return {"tool": "WebScanner-DACN", "meta": meta,
            "findings": [from_scanner(f) for f in result.get("findings", [])]}
