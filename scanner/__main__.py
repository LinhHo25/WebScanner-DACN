"""Bản xem trước của CLI (tuần 5): `python -m scanner <url>`.

Hiện chỉ crawl và chạy plugin header/cookie, rồi in kết quả ra màn hình.
CLI đầy đủ (chọn plugin, xuất JSON/HTML, lưu CSDL) sẽ làm ở tuần 5–7.
"""

from __future__ import annotations

import argparse
import logging
import sys

from . import USER_AGENT, __version__
from .engine import Engine, ScanResult
from .http_client import HttpClient
from .scope import is_lab_target


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m scanner",
        description="[BẢN XEM TRƯỚC CLI tuần 5] Dò quét website lab. "
        "CHỈ dùng với localhost hoặc lab tự dựng.",
    )
    p.add_argument("url", help="URL xuất phát, ví dụ http://localhost:8081/")
    p.add_argument("--max-depth", type=int, default=2, help="độ sâu crawl tối đa (mặc định 2)")
    p.add_argument("--max-pages", type=int, default=50, help="số trang tối đa (mặc định 50)")
    p.add_argument("--delay", type=float, default=0.0, help="giây nghỉ giữa hai request")
    p.add_argument("--timeout", type=float, default=10.0, help="timeout mỗi request (giây)")
    p.add_argument("--cookie", help='cookie phiên, ví dụ "PHPSESSID=abc; security=low"')
    p.add_argument("-v", "--verbose", action="store_true", help="in log từng request")
    p.add_argument("--version", action="version", version=f"{USER_AGENT} ({__version__})")
    return p


def print_result(result: ScanResult, out=None) -> None:
    out = out or sys.stdout  # lấy lúc gọi, không gán cứng lúc import
    w = lambda s="": print(s, file=out)  # noqa: E731
    w(f"Mục tiêu: {result.target}")
    w(f"Thời gian: {(result.finished_at - result.started_at).total_seconds():.1f}s")
    w()
    w(f"== Trang đã crawl ({len(result.pages)}) ==")
    for p in result.pages:
        w(f"  [{p.status_code}] depth={p.depth} {p.url}  (link: {len(p.links)}, form: {len(p.forms)})")
    forms = [(p.url, f) for p in result.pages for f in p.forms]
    w()
    w(f"== Form ({len(forms)}) ==")
    for page_url, f in forms:
        fields = ", ".join(f"{i.name}:{i.type}" for i in f.inputs) or "(không có ô nhập)"
        w(f"  {f.method} {f.action}  <- {page_url}")
        w(f"      ô nhập: {fields}")
    w()
    w(f"== Phát hiện ({len(result.findings)}) ==")
    for f in result.findings:
        w(f"  [{f.severity.value}] {f.type} | {f.param} | {f.url}")
        w(f"      {f.description}")
    for err in result.errors:
        w(f"! {err}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # tránh lỗi mã hóa trên console Windows
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING, format="%(message)s"
    )

    if not is_lab_target(args.url):
        print(
            "Từ chối: chỉ được quét localhost hoặc địa chỉ IP nội bộ của lab "
            "(127.0.0.1, 192.168.x.x, 10.x.x.x...). Xem README.",
            file=sys.stderr,
        )
        return 2

    headers = {"Cookie": args.cookie} if args.cookie else None
    client = HttpClient(timeout=args.timeout, delay=args.delay, headers=headers)
    engine = Engine(client, max_depth=args.max_depth, max_pages=args.max_pages)
    result = engine.scan(args.url)
    print_result(result)
    return 1 if not result.pages else 0


if __name__ == "__main__":
    raise SystemExit(main())
