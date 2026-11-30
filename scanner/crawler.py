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
from .js_discovery import MAX_SCRIPT_BYTES, MAX_SCRIPTS, extract_endpoints, script_urls, select_endpoints
from .models import Form, FormInput, Page
from .scope import is_excluded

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
        exclude: list[re.Pattern] | None = None,
        seed_urls: list[str] | None = None,
        js_discovery: bool = False,
    ) -> None:
        self.client = client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.on_page = on_page  # gọi sau mỗi trang tải xong (để báo tiến trình)
        self.exclude = exclude or []  # regex đã biên dịch: URL khớp thì không tải, không gửi form
        self.seed_urls = seed_urls or []  # URL xuất phát bổ sung do người dùng cung cấp (cùng origin)
        self.js_discovery = js_discovery  # tìm endpoint trong JavaScript (SPA)
        self.js_endpoints: list[str] = []  # URL các endpoint đã tìm thấy và tải được

    def crawl(self, start_url: str) -> list[Page]:
        start = normalize_url(start_url)
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        queued = {start}
        for seed in self.seed_urls:
            seed = normalize_url(seed)
            if seed not in queued and same_origin(seed, start) and not is_excluded(seed, self.exclude):
                queued.add(seed)
                queue.append((seed, 0))
        fetched: set[str] = set()
        pages: list[Page] = []
        scripts: list[str] = []  # <script src> cùng origin, chỉ gom khi bật js_discovery
        self.js_endpoints = []

        while queue and len(pages) < self.max_pages:
            url, depth = queue.popleft()
            page = self._fetch_page(url, depth, start, fetched, scripts)
            if page is None:
                continue
            pages.append(page)
            if depth >= self.max_depth:
                continue
            for link in page.links:
                if link in queued or not same_origin(link, start) or _is_static(link):
                    continue
                queued.add(link)
                queue.append((link, depth + 1))

        if self.js_discovery and scripts:
            self._crawl_js_endpoints(start, scripts, pages, fetched, queued)
        return pages

    def _fetch_page(self, url: str, depth: int, start: str, fetched: set[str], scripts: list[str]) -> Page | None:
        """Tải một URL và dựng Page; None nếu bị loại trừ, lỗi mạng, ra ngoài origin hoặc đã có."""
        if is_excluded(url, self.exclude):
            return None
        resp = self.client.get(url)
        if resp is None:
            return None
        final_url = normalize_url(resp.url)
        if not same_origin(final_url, start) or final_url in fetched or is_excluded(final_url, self.exclude):
            return None  # bị redirect ra ngoài origin, hoặc trang đã có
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
            page.links = [u for u in extract_links(resp.text, final_url) if not is_excluded(u, self.exclude)]
            page.forms = [f for f in extract_forms(resp.text, final_url) if not is_excluded(f.action, self.exclude)]
            if self.js_discovery:
                for src in script_urls(resp.text, final_url):
                    if same_origin(src, start) and src not in scripts:
                        scripts.append(src)
        if self.on_page:
            self.on_page(page)
        log.info("[%s] depth=%d %s", resp.status_code, depth, final_url)
        return page

    def _crawl_js_endpoints(
        self, start: str, scripts: list[str], pages: list[Page], fetched: set[str], queued: set[str]
    ) -> None:
        """Tải các file JS, tìm endpoint và GET chúng như các trang độ sâu 1 (ngân sách riêng, không tính vào max_pages)."""
        found: list[str] = []
        for src in scripts[:MAX_SCRIPTS]:
            resp = self.client.get(src)
            if resp is None or resp.status_code != 200 or len(resp.content) > MAX_SCRIPT_BYTES:
                continue
            found += extract_endpoints(resp.text)
        for url in select_endpoints(start, found, self.exclude):
            url = normalize_url(url)
            if url in queued:
                continue
            queued.add(url)
            page = self._fetch_page(url, 1, start, fetched, [])
            if page is not None:
                pages.append(page)
                self.js_endpoints.append(page.url)


def _set_cookie_lines(resp) -> list[str]:
    """Lấy từng dòng Set-Cookie của phản hồi và của các bước chuyển hướng trước nó.

    Nhiều ứng dụng (DVWA) cấp cookie phiên ngay ở phản hồi 302 rồi mới chuyển tới trang đăng nhập,
    nên chỉ đọc phản hồi cuối sẽ bỏ sót cookie."""
    lines: list[str] = []
    for hop in [*getattr(resp, "history", []), resp]:
        for line in _single_set_cookie_lines(hop):
            if line not in lines:
                lines.append(line)
    return lines


def _single_set_cookie_lines(resp) -> list[str]:
    """Lấy từng dòng Set-Cookie của một phản hồi (requests gộp nhiều dòng vào một header nên phải đọc từ raw)."""
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    value = resp.headers.get("Set-Cookie")
    return [value] if value else []
