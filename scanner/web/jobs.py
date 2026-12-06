"""Quản lý các lần quét chạy nền cho Web UI (mỗi lần quét một thread).

Trạng thái lưu trong bộ nhớ của tiến trình web; kết quả cuối cùng được ghi vào SQLite
bằng một ScanStore mở mới trong chính thread quét (sqlite3 không dùng chung kết nối giữa thread).
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field

from ..checks import ActiveCheck, checks_by_name
from ..engine import Engine
from ..http_client import HttpClient
from ..storage import ScanStore

MAX_LOG_LINES = 300
CRAWL_WEIGHT = 30  # crawl chiếm 30% thanh tiến trình, các plugin chiếm 70%


@dataclass
class ScanParams:
    target: str
    max_depth: int = 2
    max_pages: int = 50
    delay: float = 0.0
    timeout: float = 10.0
    max_requests: int = 400
    cookie: str = ""
    exclude: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    seed_urls: list[str] = field(default_factory=list)
    js_discovery: bool = False


@dataclass
class Job:
    id: str
    params: ScanParams
    status: str = "running"  # running | done | failed
    stage: str = "crawl"
    percent: int = 0
    message: str = "Đang khởi động..."
    logs: list[str] = field(default_factory=list)
    scan_id: int | None = None
    error: str = ""
    started: float = field(default_factory=time.time)

    def snapshot(self, since: int = 0) -> dict:
        return {
            "id": self.id,
            "target": self.params.target,
            "status": self.status,
            "stage": self.stage,
            "percent": self.percent,
            "message": self.message,
            "scan_id": self.scan_id,
            "error": self.error,
            "elapsed": round(time.time() - self.started, 1),
            "log_offset": since,
            "logs": self.logs[since:],
            "log_total": len(self.logs),
        }


class JobManager:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def running(self) -> Job | None:
        with self._lock:
            return next((j for j in self._jobs.values() if j.status == "running"), None)

    def start(self, params: ScanParams, background: bool = True) -> Job:
        job = Job(id=secrets.token_urlsafe(8), params=params)
        with self._lock:
            self._jobs[job.id] = job
        if background:
            threading.Thread(target=self._run, args=(job,), daemon=True).start()
        else:
            self._run(job)
        return job

    # ---- chạy trong thread nền ----
    def _log(self, job: Job, text: str) -> None:
        job.logs.append(time.strftime("%H:%M:%S ") + text)
        if len(job.logs) > MAX_LOG_LINES:
            del job.logs[: len(job.logs) - MAX_LOG_LINES]

    def _on_progress(self, job: Job, stage: str, done: int, total: int, message: str) -> None:
        job.stage = stage
        job.message = message
        ratio = min(done / total, 1.0) if total else 1.0
        if stage == "crawl":
            job.percent = int(CRAWL_WEIGHT * ratio)
        elif stage == "check":
            job.percent = int(CRAWL_WEIGHT + (100 - CRAWL_WEIGHT) * ratio)
        else:
            job.percent = 100
        # crawl có thể tới hàng chục trang: chỉ ghi log mỗi 5 trang để log không tràn
        if stage != "crawl" or done == 0 or done % 5 == 0 or message.startswith("Crawl xong"):
            self._log(job, message)

    def _run(self, job: Job) -> None:
        p = job.params
        try:
            checks = checks_by_name(p.checks)
            for c in checks:
                if isinstance(c, ActiveCheck):
                    c.max_requests = p.max_requests
            headers = {"Cookie": p.cookie} if p.cookie else None
            client = HttpClient(timeout=p.timeout, delay=p.delay, headers=headers)
            engine = Engine(
                client, checks=checks, max_depth=p.max_depth, max_pages=p.max_pages,
                on_progress=lambda *a: self._on_progress(job, *a), exclude=p.exclude,
                seed_urls=p.seed_urls, js_discovery=p.js_discovery,
            )
            result = engine.scan(p.target)
            config = {"delay": p.delay, "timeout": p.timeout, "max_requests": p.max_requests,
                      "exclude": p.exclude, "seed_urls": p.seed_urls, "js_discovery": p.js_discovery}
            with ScanStore(self.db_path) as store:  # kết nối riêng cho thread này
                job.scan_id = store.save(result, p.max_depth, p.max_pages, p.checks, config)
            for err in result.errors:
                self._log(job, f"! {err}")
            # Gán mọi trường phụ TRƯỚC khi đổi status: Web UI thăm dò status từ thread khác, thấy
            # status "done"/"failed" là đọc ngay error/percent/message nên chúng phải sẵn sàng rồi.
            if not result.pages:
                job.error = result.errors[0] if result.errors else "Không tải được trang nào."
            job.percent = 100
            job.message = f"Hoàn tất: {len(result.pages)} trang, {len(result.findings)} phát hiện"
            job.status = "done" if result.pages else "failed"
        except Exception as exc:  # không để thread chết im lặng
            job.error = f"{type(exc).__name__}: {exc}"
            self._log(job, f"! Lỗi: {job.error}")
            job.status = "failed"
