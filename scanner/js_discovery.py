"""Tìm endpoint ẩn trong JavaScript của ứng dụng một trang (SPA) khi crawler HTML không thấy link nào.

Ứng dụng SPA (ví dụ Juice Shop) chỉ trả về một trang HTML rỗng và gọi API từ file JavaScript, nên
crawler theo <a href> chỉ thấy đúng một trang. Module này (bật bằng --js-discovery):
- lấy các <script src> trong trang đã crawl (crawler chỉ tải file cùng origin);
- tải về (có giới hạn số file và dung lượng) và tìm các chuỗi đường dẫn bắt đầu bằng "/";
- hiểu cả chuỗi template literal, ví dụ `${this.host}/rest/products/search?q=${t}`:
  phần ${...} đứng đầu bị bỏ, ${...} trong đường dẫn thay bằng 1, ${...} trong giá trị query để trống;
- chỉ trả về đường dẫn cùng origin, không khớp --exclude, không có dấu hiệu nguy hiểm
  (đổi mật khẩu, reset, xóa, đăng xuất...). Công cụ chỉ GET các đường dẫn này như mọi trang khác.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .scope import DANGEROUS_ACTION_RE, is_excluded

MAX_SCRIPTS = 10  # số file JS tối đa được tải
MAX_SCRIPT_BYTES = 4_000_000  # bỏ qua file JS lớn hơn mức này
MAX_ENDPOINTS = 60  # số endpoint tối đa đưa vào crawl

# Chuỗi trong dấu nháy bắt đầu bằng "/" hoặc bằng ${...} (template literal), không chứa khoảng trắng.
_STRING_RE = re.compile(r"""(["'`])(?=/|\$\{)([^"'`\s\\]{1,250})\1""")
_PLACEHOLDER_RE = re.compile(r"\$\{[^}]*\}")
_PATH_OK_RE = re.compile(r"^/[A-Za-z0-9_\-.~%/]*(\?[A-Za-z0-9_\-.~%/=&,+:]*)?$")
_WORD_RE = re.compile(r"[A-Za-z]{3,}")
_STATIC_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".js", ".map", ".woff",
    ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".mp3", ".mp4", ".html", ".htm", ".json", ".xml",
)  # fmt: skip
_API_HINT_RE = re.compile(r"^/(api|rest|graphql|v\d+)\b", re.IGNORECASE)


def script_urls(html: str, base_url: str) -> list[str]:
    """Các <script src> trong trang, đã đổi sang URL tuyệt đối (chưa lọc origin)."""
    soup = BeautifulSoup(html, "lxml")
    out: list[str] = []
    for tag in soup.find_all("script", src=True):
        src = (tag["src"] or "").strip()
        if not src or src.startswith("data:"):
            continue
        url = urljoin(base_url, src)
        if urlsplit(url).scheme in ("http", "https") and url not in out:
            out.append(url)
    return out


def _clean(raw: str) -> str | None:
    """Đổi một chuỗi tìm được thành đường dẫn chuẩn, hoặc None nếu không giống đường dẫn."""
    while raw.startswith("${"):  # ${this.hostServer}/rest/... -> /rest/...
        m = _PLACEHOLDER_RE.match(raw)
        if not m:
            return None
        raw = raw[m.end():]
    if not raw.startswith("/") or raw.startswith("//"):
        return None
    path, sep, query = raw.partition("?")
    path = _PLACEHOLDER_RE.sub("1", path)
    query = _PLACEHOLDER_RE.sub("", query)
    cleaned = path + (sep + query if sep else "")
    if not _PATH_OK_RE.match(cleaned) or not _WORD_RE.search(path):
        return None
    if path.lower().endswith(_STATIC_EXT) or "//" in path:
        return None
    return cleaned


def extract_endpoints(js_text: str) -> list[str]:
    """Đường dẫn dạng "/..." (có thể kèm query) tìm thấy trong mã JavaScript, không trùng lặp."""
    found: list[str] = []
    seen: set[str] = set()
    for m in _STRING_RE.finditer(js_text):
        path = _clean(m.group(2))
        if path and path not in seen:
            seen.add(path)
            found.append(path)
    return found


def select_endpoints(
    base_url: str,
    endpoints: Iterable[str],
    exclude: list[re.Pattern] | None = None,
    limit: int = MAX_ENDPOINTS,
) -> list[str]:
    """URL tuyệt đối (cùng origin với base_url) của các endpoint an toàn để GET; API (/api, /rest) xếp trước."""
    origin = urlsplit(base_url)
    out: list[str] = []
    for ep in endpoints:
        if DANGEROUS_ACTION_RE.search(ep):
            continue
        url = f"{origin.scheme}://{origin.netloc}{ep}"
        if is_excluded(url, exclude) or url in out:
            continue
        out.append(url)
    out.sort(key=lambda u: (not _API_HINT_RE.match(urlsplit(u).path), "?" not in u))
    return out[:limit]
