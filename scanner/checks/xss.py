"""Phát hiện XSS phản chiếu (reflected) và lưu trữ (stored) bằng dấu vết (marker) duy nhất.

Plugin không thực thi JavaScript. Payload chỉ chứa marker, dấu nháy và một thẻ giả
`<zz...>` để xem ký tự đặc biệt có bị mã hóa HTML khi xuất ra hay không.
Không phát hiện được DOM-based XSS (cần trình duyệt thật).
"""

from __future__ import annotations

import re
import uuid

from ..crawler import same_origin
from ..injection import InjectionPoint, build_points, is_dangerous
from ..models import Finding, Page, Severity
from .base import ActiveCheck

XSS_REFLECTED = "xss-reflected"
XSS_STORED = "xss-stored"

RECOMMENDATION = (
    "Mã hóa dữ liệu khi xuất ra HTML theo ngữ cảnh (HTML body, thuộc tính, JavaScript, URL) bằng "
    "thư viện của framework; kiểm tra và lọc dữ liệu đầu vào; thêm header Content-Security-Policy "
    "để hạn chế script chạy trái phép; đặt cờ HttpOnly cho cookie phiên."
)


def new_marker() -> str:
    return "xs" + uuid.uuid4().hex[:8]


def make_payload(marker: str) -> str:
    """marker + nháy đơn + nháy kép + thẻ giả mang marker."""
    return f"{marker}'\"<zz{marker}>"


def _snippet(body: str, idx: int, length: int = 90) -> str:
    return " ".join(body[max(0, idx - 30): idx + length].split())


def _inside(body: str, idx: int, open_tag: str, close_tag: str) -> bool:
    """Vị trí idx có nằm trong cặp thẻ open_tag...close_tag chưa đóng (ví dụ textarea, title) không."""
    prefix = body[:idx].lower()
    return prefix.rfind(open_tag) > prefix.rfind(close_tag)


def analyze_reflection(body: str, marker: str) -> tuple[str, str] | None:
    """Xác định marker có được phản chiếu mà KHÔNG mã hóa trong ngữ cảnh HTML hay không.

    Trả về (loại, đoạn trích) với loại là "thẻ HTML" hoặc "thuộc tính", hoặc None nếu an toàn
    (không phản chiếu, hoặc đã bị mã hóa như &lt; &quot;).
    """
    tag = f"<zz{marker}>"
    pos = body.find(tag)
    if pos >= 0 and not (
        _inside(body, pos, "<textarea", "</textarea")
        or _inside(body, pos, "<title", "</title")
        or _inside(body, pos, "<!--", "-->")
    ):
        return "thẻ HTML", _snippet(body, pos - len(marker) - 3)
    # thoát khỏi thuộc tính: nháy tương ứng còn nguyên ngay sau marker, và marker nằm trong một thẻ
    for m in re.finditer(re.escape(marker), body):
        lt, gt = body.rfind("<", 0, m.start()), body.rfind(">", 0, m.start())
        if lt <= gt:
            continue  # không nằm trong thẻ
        tag_prefix = body[lt: m.start()]
        tail = body[m.end(): m.end() + 2]
        if tag_prefix.count('"') % 2 == 1 and tail[1:2] == '"':
            return "thuộc tính", _snippet(body, lt, 120)
        if tag_prefix.count("'") % 2 == 1 and tail[:1] == "'":
            return "thuộc tính", _snippet(body, lt, 120)
    return None


class XssCheck(ActiveCheck):
    """Phát hiện XSS phản chiếu và XSS lưu trữ bằng marker (không phát hiện DOM XSS)."""

    name = "xss"

    def __init__(self, max_requests: int = 400, max_points: int = 40, max_refetch: int = 30) -> None:
        super().__init__(max_requests)
        self.max_points = max_points
        self.max_refetch = max_refetch

    def run(self, target: str, pages: list[Page]) -> list[Finding]:
        findings: list[Finding] = []
        stored_actions: set[tuple[str, str]] = set()
        findings += self._stored(target, pages, stored_actions)
        for point in build_points(pages, target, self.max_points, self.exclude):
            if self.exhausted:
                break
            if (point.method, point.url) in stored_actions:
                continue  # form đã báo XSS lưu trữ, không báo trùng thành phản chiếu
            f = self._reflected(point)
            if f:
                findings.append(f)
        return findings

    # ---------- XSS phản chiếu ----------
    def _reflected(self, point: InjectionPoint) -> Finding | None:
        marker = new_marker()
        payload = make_payload(marker)
        data = point.with_value(payload)
        if point.method == "POST":
            resp = self.send("POST", point.url, data=data)
        else:
            resp = self.send("GET", point.url, params=data)
        if resp is None or "html" not in resp.headers.get("Content-Type", "").lower():
            return None
        hit = analyze_reflection(resp.text, marker)
        if not hit:
            return None
        ctx, snippet = hit
        return Finding(
            type=XSS_REFLECTED,
            url=point.url,
            param=point.param,
            severity=Severity.MEDIUM,
            evidence=f"{point.method} | Payload: {payload} | Phản chiếu không mã hóa (ngữ cảnh {ctx}): {snippet}",
            description=(
                "Giá trị của tham số được phản chiếu trong trang mà không mã hóa HTML, "
                "kẻ tấn công có thể chèn thẻ/script vào trang nạn nhân (XSS phản chiếu)."
            ),
            recommendation=RECOMMENDATION,
        )

    # ---------- XSS lưu trữ ----------
    def _stored(self, target: str, pages: list[Page], stored_actions: set[tuple[str, str]]) -> list[Finding]:
        """Gửi marker vào form POST, rồi tải lại các trang để tìm marker chưa mã hóa."""
        findings: list[Finding] = []
        forms = []
        seen: set[tuple[str, str]] = set()
        for page in pages:
            for form in page.forms:
                key = (form.method, form.action)
                if (
                    form.method != "POST"
                    or key in seen
                    or is_dangerous(form.action)
                    or not same_origin(form.action, target)
                ):
                    continue
                seen.add(key)
                forms.append((page, form))
        html_pages = [p.url for p in pages if p.is_html][: self.max_refetch]

        for page, form in forms:
            if self.exhausted:
                break
            fields = [i for i in form.inputs if i.type in ("text", "textarea", "search", "email", "url", "")]
            if not fields:
                continue
            marker = new_marker()
            payload = make_payload(marker)
            data = {}
            for inp in form.inputs:
                if inp.type in ("file", "button", "reset", "image", "password"):
                    continue
                data[inp.name] = payload if inp in fields else (inp.value or "test")
            resp = self.send("POST", form.action, data=data)
            if resp is None:
                continue
            candidates = list(dict.fromkeys([page.url, form.action, *html_pages]))
            for url in candidates:
                if self.exhausted:
                    break
                r = self.send("GET", url)
                if r is None or "html" not in r.headers.get("Content-Type", "").lower():
                    continue
                hit = analyze_reflection(r.text, marker)
                if hit:
                    ctx, snippet = hit
                    findings.append(
                        Finding(
                            type=XSS_STORED,
                            url=form.action,
                            param=", ".join(i.name for i in fields),
                            severity=Severity.HIGH,
                            evidence=(
                                f"POST | Payload: {payload} | Sau khi gửi form, tải lại {url} vẫn thấy marker "
                                f"không mã hóa (ngữ cảnh {ctx}): {snippet}"
                            ),
                            description=(
                                "Dữ liệu người dùng gửi qua form được lưu và xuất ra trang mà không mã hóa HTML, "
                                "mọi người xem trang đều bị ảnh hưởng (XSS lưu trữ)."
                            ),
                            recommendation=RECOMMENDATION,
                        )
                    )
                    stored_actions.add(("POST", form.action))
                    break
        return findings
