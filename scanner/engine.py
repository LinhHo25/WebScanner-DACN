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

log = logging.getLogger(__name__)

# Điểm cắm sau bước tạo Finding: nhận danh sách phát hiện, trả về danh sách đã xử lý.
# Dự phòng cho việc gắn AI sau này (lọc cảnh báo sai, giải thích, đề xuất cách sửa).
PostProcessor = Callable[[list[Finding]], list[Finding]]


@dataclass
class ScanResult:
    target: str
    started_at: datetime
    finished_at: datetime
    pages: list[Page] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class Engine:
    def __init__(
        self,
        client: HttpClient | None = None,
        checks: list[BaseCheck] | None = None,
        max_depth: int = 2,
        max_pages: int = 50,
        postprocessors: list[PostProcessor] | None = None,
    ) -> None:
        self.client = client or HttpClient()
        self.checks = checks if checks is not None else default_checks()
        self.crawler = Crawler(self.client, max_depth=max_depth, max_pages=max_pages)
        self.postprocessors = postprocessors or []

    def scan(self, target: str) -> ScanResult:
        started = datetime.now()
        errors: list[str] = []

        pages = self.crawler.crawl(target)
        if not pages:
            errors.append(f"Không tải được trang nào từ {target}: {self.client.last_error}")

        findings: list[Finding] = []
        for check in self.checks:
            try:
                check.bind(self.client)  # plugin chủ động dùng chung HttpClient (throttle, đếm request)
                findings += check.run(target, pages)
            except Exception as exc:  # một plugin lỗi không được làm hỏng cả lần quét
                log.exception("Plugin %s lỗi", check.name)
                errors.append(f"Plugin {check.name} lỗi: {type(exc).__name__}: {exc}")

        for post in self.postprocessors:
            findings = post(findings)

        findings.sort(key=lambda f: (-f.severity.rank, f.type, f.url, f.param))
        return ScanResult(
            target=target,
            started_at=started,
            finished_at=datetime.now(),
            pages=pages,
            findings=findings,
            errors=errors,
        )
