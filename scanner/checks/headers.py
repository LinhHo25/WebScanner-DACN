"""Kiểm tra cấu hình thiếu an toàn của HTTP response header và cookie (nhóm Misconfiguration).

Plugin này chỉ phân tích các response mà crawler đã tải, không gửi request thêm.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from ..models import Finding, Page, Severity
from .base import BaseCheck

MISSING_HEADER = "missing-security-header"
INSECURE_COOKIE = "insecure-cookie"


class SecurityHeadersCheck(BaseCheck):
    name = "headers"

    def run(self, target: str, pages: list[Page]) -> list[Finding]:
        findings: list[Finding] = []
        for page in pages:
            if page.is_html:
                findings += self._check_headers(page)
            findings += self._check_cookies(page)
        return findings

    # ---------- header ----------
    def _check_headers(self, page: Page) -> list[Finding]:
        h = page.headers
        out: list[Finding] = []
        csp = h.get("content-security-policy", "")

        def missing(header: str, severity: Severity, desc: str, rec: str) -> None:
            out.append(
                Finding(
                    type=MISSING_HEADER,
                    url=page.url,
                    param=header,
                    severity=severity,
                    evidence=f"Response không có header {header}",
                    description=desc,
                    recommendation=rec,
                )
            )

        if not csp:
            missing(
                "Content-Security-Policy",
                Severity.MEDIUM,
                "Thiếu CSP nên trình duyệt không có chính sách hạn chế nguồn script, "
                "làm tăng tác hại nếu có lỗ hổng XSS.",
                "Khai báo Content-Security-Policy chặt chẽ, ví dụ default-src 'self'.",
            )
        # frame-ancestors trong CSP có tác dụng thay X-Frame-Options.
        if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
            missing(
                "X-Frame-Options",
                Severity.MEDIUM,
                "Trang có thể bị nhúng vào <iframe> của site khác, tạo điều kiện cho clickjacking.",
                "Thêm X-Frame-Options: DENY (hoặc SAMEORIGIN), hoặc CSP frame-ancestors.",
            )
        xcto = h.get("x-content-type-options", "")
        if xcto.strip().lower() != "nosniff":
            out.append(
                Finding(
                    type=MISSING_HEADER,
                    url=page.url,
                    param="X-Content-Type-Options",
                    severity=Severity.LOW,
                    evidence=(
                        f"X-Content-Type-Options: {xcto}" if xcto
                        else "Response không có header X-Content-Type-Options"
                    ),  # fmt: skip
                    description="Trình duyệt có thể tự đoán lại kiểu nội dung (MIME sniffing).",
                    recommendation="Thêm X-Content-Type-Options: nosniff.",
                )
            )
        if urlsplit(page.url).scheme == "https" and "strict-transport-security" not in h:
            missing(
                "Strict-Transport-Security",
                Severity.MEDIUM,
                "Site dùng HTTPS nhưng không ép trình duyệt luôn dùng HTTPS (HSTS).",
                "Thêm Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            )
        if "referrer-policy" not in h:
            missing(
                "Referrer-Policy",
                Severity.LOW,
                "Không có chính sách Referer nên URL đầy đủ có thể bị gửi sang site khác.",
                "Thêm Referrer-Policy: strict-origin-when-cross-origin (hoặc chặt hơn).",
            )
        return out

    # ---------- cookie ----------
    def _check_cookies(self, page: Page) -> list[Finding]:
        out: list[Finding] = []
        https = urlsplit(page.url).scheme == "https"
        for line in page.set_cookies:
            name, attrs = parse_set_cookie(line)
            if not name:
                continue

            def bad(severity: Severity, flag: str, desc: str, rec: str) -> None:
                out.append(
                    Finding(
                        type=INSECURE_COOKIE,
                        url=page.url,
                        param=name,
                        severity=severity,
                        evidence=f"Set-Cookie thiếu thuộc tính {flag}: {_redact(line)}",
                        description=desc,
                        recommendation=rec,
                    )
                )

            if "httponly" not in attrs:
                bad(
                    Severity.MEDIUM,
                    "HttpOnly",
                    "JavaScript đọc được cookie, nên XSS có thể đánh cắp phiên.",
                    "Đặt cờ HttpOnly cho cookie phiên.",
                )
            if "secure" not in attrs:
                bad(
                    Severity.LOW if https else Severity.INFO,
                    "Secure",
                    "Cookie có thể bị gửi qua kết nối HTTP không mã hóa."
                    + ("" if https else " (Trang đang chạy HTTP nên chỉ mang tính khuyến nghị.)"),
                    "Đặt cờ Secure và phục vụ site qua HTTPS.",
                )
            if "samesite" not in attrs:
                bad(
                    Severity.LOW,
                    "SameSite",
                    "Cookie được gửi cả trong request chéo site, làm tăng nguy cơ CSRF.",
                    "Đặt SameSite=Lax hoặc SameSite=Strict.",
                )
        return out


def parse_set_cookie(line: str) -> tuple[str, dict[str, str]]:
    """Tách một dòng Set-Cookie thành (tên cookie, {thuộc tính viết thường: giá trị})."""
    first, *rest = [part.strip() for part in line.split(";")]
    name = first.split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for part in rest:
        if not part:
            continue
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return name, attrs


def _redact(line: str) -> str:
    """Che giá trị cookie trong bằng chứng để không lưu token phiên vào báo cáo."""
    first, sep, rest = line.partition(";")
    name, eq, _ = first.partition("=")
    return f"{name}{eq}<đã che>{sep}{rest}"
