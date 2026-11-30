"""Engine: crawler -> các plugin kiểm tra -> danh sách Finding.

CLI (tuần 5) và Web UI (tuần 7) đều gọi Engine, nên logic quét chỉ có một chỗ.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from .checks import BaseCheck, default_checks
from .crawler import Crawler
from .http_client import HttpClient
from .models import Finding, Page
from .scope import compile_exclude

log = logging.getLogger(__name__)

# Điểm cắm sau bước tạo Finding: nhận danh sách phát hiện, trả về danh sách đã xử lý.
# Dự phòng cho việc gắn AI sau này (lọc cảnh báo sai, giải thích, đề xuất cách sửa).
PostProcessor = Callable[[list[Finding]], list[Finding]]

# Callback báo tiến trình: on_progress(stage, done, total, message)
#   stage: "crawl" | "check" | "done"
#   done/total: số trang đã tải/tối đa (crawl) hoặc số plugin đã xong/tổng (check)
#   message: dòng log tiếng Việt để hiển thị
ProgressCallback = Callable[[str, int, int, str], None]


@dataclass
class ScanResult:
    target: str
    started_at: datetime
    finished_at: datetime
    pages: list[Page] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    js_endpoints: list[str] = field(default_factory=list)  # endpoint tìm thấy trong JavaScript (--js-discovery)
    request_count: int = 0  # tổng số request đã gửi (crawl + plugin)


class Engine:
    def __init__(
        self,
        client: HttpClient | None = None,
        checks: list[BaseCheck] | None = None,
        max_depth: int = 2,
        max_pages: int = 50,
        postprocessors: list[PostProcessor] | None = None,
        on_progress: ProgressCallback | None = None,
        exclude: list[str] | None = None,
        seed_urls: list[str] | None = None,
        js_discovery: bool = False,
    ) -> None:
        self.client = client or HttpClient()
        self.checks = checks if checks is not None else default_checks()
        self.max_pages = max_pages
        self.on_progress = on_progress
        self.exclude = compile_exclude(exclude)
        self.crawler = Crawler(
            self.client, max_depth=max_depth, max_pages=max_pages, on_page=self._on_page,
            exclude=self.exclude, seed_urls=seed_urls, js_discovery=js_discovery,
        )
        self.postprocessors = postprocessors or []

    def _emit(self, stage: str, done: int, total: int, message: str) -> None:
        if self.on_progress is None:
            return
        try:
            self.on_progress(stage, done, total, message)
        except Exception:  # callback lỗi không được làm hỏng lần quét
            log.exception("Callback tiến trình lỗi")

    def _on_page(self, page: Page) -> None:
        self._pages_done += 1
        self._emit("crawl", self._pages_done, self.max_pages,
                   f"Đã tải {self._pages_done} trang: {page.url}")

    def scan(self, target: str) -> ScanResult:
        started = datetime.now()
        errors: list[str] = []

        self._pages_done = 0
        self._emit("crawl", 0, self.max_pages, f"Bắt đầu crawl {target}")
        pages = self.crawler.crawl(target)
        self._emit("crawl", len(pages), self.max_pages,
                   f"Crawl xong: {len(pages)} trang, {self.client.request_count} request")
        if self.crawler.js_discovery:
            self._emit("crawl", len(pages), self.max_pages,
                       f"JS discovery: {len(self.crawler.js_endpoints)} endpoint tìm thấy trong JavaScript")
        if not pages:
            errors.append(f"Không tải được trang nào từ {target}: {self.client.last_error}")

        findings: list[Finding] = []
        total = len(self.checks)
        for i, check in enumerate(self.checks):
            self._emit("check", i, total, f"Bắt đầu plugin {check.name}")
            before = len(findings)
            try:
                check.exclude = self.exclude
                check.bind(self.client)  # plugin chủ động dùng chung HttpClient (throttle, đếm request)
                findings += check.run(target, pages)
            except Exception as exc:  # một plugin lỗi không được làm hỏng cả lần quét
                log.exception("Plugin %s lỗi", check.name)
                errors.append(f"Plugin {check.name} lỗi: {type(exc).__name__}: {exc}")
            self._emit("check", i + 1, total,
                       f"Xong plugin {check.name}: {len(findings) - before} phát hiện "
                       f"(tổng {self.client.request_count} request)")

        for post in self.postprocessors:
            findings = post(findings)

        findings.sort(key=lambda f: (-f.severity.rank, f.type, f.url, f.param))
        self._emit("done", total, total, f"Hoàn tất: {len(pages)} trang, {len(findings)} phát hiện")
        return ScanResult(
            target=target,
            started_at=started,
            finished_at=datetime.now(),
            pages=pages,
            findings=findings,
            errors=errors,
            js_endpoints=list(self.crawler.js_endpoints),
            request_count=self.client.request_count,
        )
