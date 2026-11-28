"""Crawler duyệt theo chiều rộng (BFS), chỉ đi trong cùng origin với URL xuất phát.

Crawler KHÔNG gửi form (tránh tác dụng phụ), chỉ ghi lại form để plugin dùng sau.
"""

from __future__ import annotations

import logging
import re
from collections import deque
from collections.abc import Callable
from urllib.parse import urldefrag, urljoin, urlsplit

from bs4 import BeautifulSoup

from .http_client import HttpClient
from .models import Form, FormInput, Page

log = logging.getLogger(__name__)

# Link đăng xuất: bỏ qua để không làm mất phiên đăng nhập của lần quét.
_LOGOUT_RE = re.compile(r"(log|sign)[-_ ]?out", re.IGNORECASE)

# Tài nguyên tĩnh không cần tải về.
_STATIC_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".js",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz", ".mp3", ".mp4",
}  # fmt: skip

_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(url: str) -> str:
    """Bỏ fragment (#...), chuẩn hóa scheme/host về chữ thường."""
    url, _ = urldefrag(url.strip())
    parts = urlsplit(url)
    netloc = parts.netloc.lower()
    return parts._replace(scheme=parts.scheme.lower(), netloc=netloc).geturl()


def origin_of(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    port = parts.port or _DEFAULT_PORTS.get(parts.scheme, 0)
    return (parts.scheme, (parts.hostname or "").lower(), port)


def same_origin(a: str, b: str) -> bool:
    return origin_of(a) == origin_of(b)


def _is_static(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in _STATIC_EXT)


def _is_logout(url: str, text: str = "") -> bool:
    parts = urlsplit(url)
    return bool(_LOGOUT_RE.search(parts.path + "?" + parts.query) or _LOGOUT_RE.search(text))


def extract_links(html: str, base_url: str) -> list[str]:
    """Lấy các link http(s) tuyệt đối trong <a href>, bỏ link đăng xuất."""
    soup = BeautifulSoup(html, "lxml")
    links: list[str] = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith(("#", "mailto:", "javascript:", "tel:")):
            continue
        absolute = normalize_url(urljoin(base_url, href))
        if urlsplit(absolute).scheme not in ("http", "https"):
            continue
        if _is_logout(absolute, a.get_text(" ", strip=True)):
            continue
        if absolute not in links:
            links.append(absolute)
    return links


def extract_forms(html: str, base_url: str) -> list[Form]:
    """Lấy các <form>: action (tuyệt đối), method và danh sách ô nhập."""
    soup = BeautifulSoup(html, "lxml")
    forms: list[Form] = []
    for f in soup.find_all("form"):
        action = normalize_url(urljoin(base_url, f.get("action", "").strip() or base_url))
        method = (f.get("method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            method = "GET"
        inputs: list[FormInput] = []
        for el in f.find_all(["input", "textarea", "select"]):
            name = el.get("name")
            if not name:
                continue
            if el.name == "textarea":
                itype, value = "textarea", el.get_text()
            elif el.name == "select":
                itype = "select"
                chosen = el.find("option", selected=True) or el.find("option")
                value = (chosen.get("value", chosen.get_text()) if chosen else "") or ""
            else:
                itype = (el.get("type") or "text").lower()
                value = el.get("value", "") or ""
            inputs.append(FormInput(name=name, type=itype, value=value))
        forms.append(Form(action=action, method=method, inputs=inputs))
    return forms


class Crawler:
    def __init__(
        self,
        client: HttpClient,
        max_depth: int = 2,
        max_pages: int = 50,
        on_page: Callable[[Page], None] | None = None,
    ) -> None:
        self.client = client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.on_page = on_page  # gọi sau mỗi trang tải xong (để báo tiến trình)

    def crawl(self, start_url: str) -> list[Page]:
        start = normalize_url(start_url)
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        queued = {start}
        fetched: set[str] = set()
        pages: list[Page] = []

        while queue and len(pages) < self.max_pages:
            url, depth = queue.popleft()
            resp = self.client.get(url)
            if resp is None:
                continue
            final_url = normalize_url(resp.url)
            if not same_origin(final_url, start) or final_url in fetched:
                continue  # bị redirect ra ngoài origin, hoặc trang đã có
            fetched.add(final_url)

            content_type = resp.headers.get("Content-Type", "")
            page = Page(
                url=final_url,
                status_code=resp.status_code,
                depth=depth,
                content_type=content_type,
                headers={k.lower(): v for k, v in resp.headers.items()},
                set_cookies=_set_cookie_lines(resp),
            )
            if page.is_html:
                page.links = extract_links(resp.text, final_url)
                page.forms = extract_forms(resp.text, final_url)
            pages.append(page)
            if self.on_page:
                self.on_page(page)
            log.info("[%s] depth=%d %s", resp.status_code, depth, final_url)

            if depth >= self.max_depth:
                continue
            for link in page.links:
                if link in queued or not same_origin(link, start) or _is_static(link):
                    continue
                queued.add(link)
                queue.append((link, depth + 1))
        return pages


def _set_cookie_lines(resp) -> list[str]:
    """Lấy từng dòng Set-Cookie (requests gộp nhiều dòng vào một header nên phải đọc từ raw)."""
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    value = resp.headers.get("Set-Cookie")
    return [value] if value else []
