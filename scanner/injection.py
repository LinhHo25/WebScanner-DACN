"""Dựng danh sách điểm chèn (injection point) từ dữ liệu crawler cho các plugin chủ động.

Điểm chèn là một tham số có thể thay giá trị: tham số query của URL (GET) hoặc ô nhập của
form (GET/POST, các ô còn lại được điền giá trị mặc định). An toàn:
- không bao giờ dùng form/URL có dấu hiệu đăng xuất, xóa, đổi mật khẩu;
- bỏ qua ô mật khẩu và ô upload file;
- khử trùng lặp và giới hạn số điểm.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .crawler import same_origin
from .models import Page
from .scope import is_excluded

# Hành động có thể gây tác dụng phụ: tuyệt đối không gửi payload vào đây.
DANGEROUS_ACTION_RE = re.compile(
    r"log[-_ ]?out|sign[-_ ]?out|delete|remove|destroy|\bdrop\b|reset|passw|change[-_ ]?pass|"
    r"unsubscribe|deactivate|\bdel\b",
    re.IGNORECASE,
)

_DEFAULT_BY_TYPE = {
    "email": "test@example.com",
    "number": "1",
    "tel": "0900000000",
    "url": "http://example.com",
    "submit": "Submit",
    "checkbox": "on",
    "radio": "on",
}
DEFAULT_TEXT = "test"  # giá trị điền sẵn cho ô văn bản trống (không chắc tồn tại trong CSDL)
_SKIP_TYPES = {"password", "file", "button", "reset", "image"}


def is_dangerous(url: str, text: str = "") -> bool:
    parts = urlsplit(url)
    return bool(DANGEROUS_ACTION_RE.search(parts.path + "?" + parts.query) or DANGEROUS_ACTION_RE.search(text))


@dataclass
class InjectionPoint:
    method: str  # "GET" | "POST"
    url: str  # URL không kèm query
    param: str  # tham số sẽ bị thay giá trị
    base: dict[str, str] = field(default_factory=dict)  # giá trị mặc định của mọi tham số
    source: str = ""  # trang chứa điểm chèn (để báo cáo)

    @property
    def original(self) -> str:
        return self.base.get(self.param, "")

    def with_value(self, value: str) -> dict[str, str]:
        return {**self.base, self.param: value}

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.method, self.url, self.param)


def _strip_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def build_points(
    pages: list[Page], target: str, max_points: int = 40, exclude: list[re.Pattern] | None = None
) -> list[InjectionPoint]:
    """Trả về tối đa `max_points` điểm chèn duy nhất (method, đường dẫn, tên tham số)."""
    points: dict[tuple[str, str, str], InjectionPoint] = {}

    def add(pt: InjectionPoint) -> None:
        points.setdefault(pt.key, pt)

    urls: list[tuple[str, str]] = []  # (url, trang nguồn)
    for page in pages:
        urls.append((page.url, page.url))
        urls += [(link, page.url) for link in page.links]
    for url, source in urls:
        if "?" not in url or not same_origin(url, target) or is_dangerous(url) or is_excluded(url, exclude):
            continue
        query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        base = dict(query)
        for name, _ in query:
            add(InjectionPoint("GET", _strip_query(url), name, base, source))

    for page in pages:
        for form in page.forms:
            if is_dangerous(form.action) or not same_origin(form.action, target) or is_excluded(form.action, exclude):
                continue
            base: dict[str, str] = {}
            for inp in form.inputs:
                if inp.type == "password":
                    base[inp.name] = "test"
                elif inp.type not in ("file", "button", "reset", "image"):
                    base.setdefault(inp.name, inp.value or _DEFAULT_BY_TYPE.get(inp.type, DEFAULT_TEXT))
            for inp in form.inputs:
                if inp.type in _SKIP_TYPES or inp.type in ("submit", "checkbox", "radio"):
                    continue
                add(InjectionPoint(form.method, _strip_query(form.action), inp.name, base, page.url))
    return list(points.values())[:max_points]
