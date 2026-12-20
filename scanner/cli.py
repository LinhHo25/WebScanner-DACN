"""Giao diện dòng lệnh (CLI) của WebScanner.

    python -m scanner scan <url> [tùy chọn]   quét một mục tiêu trong lab
    python -m scanner history                 xem lịch sử các lần quét đã lưu
    python -m scanner show <id>               xem lại chi tiết một lần quét
    python -m scanner report <id> -o <file>   xuất báo cáo HTML/PDF của một lần quét đã lưu
    python -m scanner checks                  liệt kê các plugin kiểm tra

Viết tắt: `python -m scanner <url>` tương đương `python -m scanner scan <url>`.
CHỈ dùng với localhost hoặc lab tự dựng.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from . import USER_AGENT, __version__
from .checks import AVAILABLE_CHECKS, ActiveCheck, checks_by_name, default_checks
from .engine import Engine, ScanResult
from .grouping import group_findings
from .http_client import HttpClient
from .report import write_report
from .scope import compile_exclude, is_lab_target
from .storage import ScanStore

DEFAULT_DB = "scanner.db"
COMMANDS = {"scan", "history", "show", "checks", "report"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m scanner",
        description="WebScanner-DACN: dò quét lỗ hổng website. CHỈ dùng với localhost hoặc lab tự dựng.",
    )
    p.add_argument("--version", action="version", version=f"{USER_AGENT} ({__version__})")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="quét một mục tiêu")
    s.add_argument("url", help="URL xuất phát, ví dụ http://localhost:8081/")
    s.add_argument("--max-depth", type=int, default=2, help="độ sâu crawl tối đa (mặc định 2)")
    s.add_argument("--max-pages", type=int, default=50, help="số trang tối đa (mặc định 50)")
    s.add_argument("--delay", type=float, default=0.0, help="giây nghỉ giữa hai request")
    s.add_argument("--timeout", type=float, default=10.0, help="timeout mỗi request (giây)")
    s.add_argument("--max-requests", type=int, default=400,
                   help="số request tối đa cho MỖI plugin chủ động (sqli, xss, exposed_files; mặc định 400)")
    s.add_argument("--cookie", help='cookie phiên, ví dụ "PHPSESSID=abc; security=low"')
    s.add_argument("--exclude", action="append", default=[], metavar="REGEX",
                   help="bỏ qua URL khớp regex (crawler không tải, plugin không gửi payload); "
                        'dùng nhiều lần được, ví dụ --exclude "setup\\.php|logout"')
    s.add_argument("--seed-url", action="append", default=[], metavar="URL",
                   help="URL xuất phát bổ sung cùng origin (do người dùng cung cấp, ví dụ endpoint API của SPA); "
                        "dùng nhiều lần được")
    s.add_argument("--js-discovery", action="store_true",
                   help="tìm thêm endpoint trong file JavaScript cùng origin (cho ứng dụng SPA như Juice Shop); "
                        "bỏ qua đường dẫn nguy hiểm (reset, đổi mật khẩu, xóa...) và --exclude")
    s.add_argument("--checks", help=f"plugin cần chạy, cách nhau bởi dấu phẩy (có: {', '.join(AVAILABLE_CHECKS)})")
    s.add_argument("--format", choices=["text", "json"], default="text", help="định dạng kết quả")
    s.add_argument("-o", "--output", help="ghi kết quả ra file thay vì màn hình")
    s.add_argument("--db", default=DEFAULT_DB, help=f"file CSDL SQLite lưu lịch sử (mặc định {DEFAULT_DB})")
    s.add_argument("--no-save", action="store_true", help="không lưu lần quét vào CSDL")
    s.add_argument("--report", metavar="FILE",
                   help="xuất thêm báo cáo ra FILE (.html hoặc .pdf) sau khi quét")
    s.add_argument("-v", "--verbose", action="store_true", help="in log từng request")

    h = sub.add_parser("history", help="liệt kê các lần quét đã lưu")
    h.add_argument("--db", default=DEFAULT_DB)
    h.add_argument("--limit", type=int, default=20)

    sh = sub.add_parser("show", help="xem chi tiết một lần quét đã lưu")
    sh.add_argument("scan_id", type=int)
    sh.add_argument("--db", default=DEFAULT_DB)
    sh.add_argument("--format", choices=["text", "json"], default="text")

    r = sub.add_parser("report", help="xuất báo cáo HTML/PDF của một lần quét đã lưu")
    r.add_argument("scan_id", type=int)
    r.add_argument("--format", choices=["html", "pdf"],
                   help="định dạng báo cáo (mặc định theo đuôi file của -o)")
    r.add_argument("-o", "--output", required=True, help="file báo cáo cần ghi")
    r.add_argument("--db", default=DEFAULT_DB)

    sub.add_parser("checks", help="liệt kê các plugin kiểm tra")
    return p


# ---------------- định dạng kết quả ----------------
def result_to_dict(result: ScanResult) -> dict:
    return {
        "target": result.target,
        "started_at": result.started_at.isoformat(timespec="seconds"),
        "finished_at": result.finished_at.isoformat(timespec="seconds"),
        "pages": [
            {
                "url": p.url,
                "status_code": p.status_code,
                "depth": p.depth,
                "content_type": p.content_type,
                "forms": [
                    {"action": f.action, "method": f.method,
                     "inputs": [{"name": i.name, "type": i.type, "value": i.value} for i in f.inputs]}
                    for f in p.forms
                ],
            }
            for p in result.pages
        ],
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
        "js_endpoints": result.js_endpoints,
        "request_count": result.request_count,
    }


def print_result(result: ScanResult, out=None) -> None:
    out = out or sys.stdout  # lấy lúc gọi, không gán cứng lúc import
    w = lambda s="": print(s, file=out)  # noqa: E731
    w(f"Mục tiêu: {result.target}")
    w(f"Thời gian: {(result.finished_at - result.started_at).total_seconds():.1f}s")
    w()
    w(f"== Trang đã crawl ({len(result.pages)}) ==")
    for p in result.pages:
        w(f"  [{p.status_code}] depth={p.depth} {p.url}  (link: {len(p.links)}, form: {len(p.forms)})")
    if result.js_endpoints:
        w()
        w(f"== Endpoint tìm thấy trong JavaScript ({len(result.js_endpoints)}) ==")
        for u in result.js_endpoints:
            w(f"  {u}")
    forms = [(p.url, f) for p in result.pages for f in p.forms]
    w()
    w(f"== Form ({len(forms)}) ==")
    for page_url, f in forms:
        fields = ", ".join(f"{i.name}:{i.type}" for i in f.inputs) or "(không có ô nhập)"
        w(f"  {f.method} {f.action}  <- {page_url}")
        w(f"      ô nhập: {fields}")
    w()
    print_issues([f.to_dict() for f in result.findings], w)
    if result.findings:
        w()
        w("Tổng hợp theo mức độ: " + summarize(f.severity.value for f in result.findings))
    for err in result.errors:
        w(f"! {err}")


MAX_URLS_PER_ISSUE = 3  # số URL in ra cho mỗi vấn đề (phần còn lại ghi "... và N URL nữa")


def print_issues(findings: list[dict], w) -> None:
    """In phát hiện theo vấn đề (đã gộp), mỗi vấn đề kèm số cảnh báo và vài URL đầu. JSON không bị ảnh hưởng."""
    issues = group_findings(findings)
    w(f"== Phát hiện ({len(issues)} vấn đề, {len(findings)} cảnh báo) ==" if findings else "== Phát hiện (0) ==")
    for g in issues:
        extra = f" (thiếu {g['detail']})" if g["detail"] else ""
        w(f"  [{g['severity']}] {g['type']} | {g['param']}{extra} | {g['count']} cảnh báo")
        if g["descriptions"]:
            w(f"      {g['descriptions'][0]}")
        for f in g["findings"][:MAX_URLS_PER_ISSUE]:
            w(f"      - {f['url']}")
        if g["count"] > MAX_URLS_PER_ISSUE:
            w(f"      ... và {g['count'] - MAX_URLS_PER_ISSUE} cảnh báo nữa")


def summarize(severities) -> str:
    counts: dict[str, int] = {}
    for s in severities:
        counts[s] = counts.get(s, 0) + 1
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    return ", ".join(f"{s}: {counts[s]}" for s in order if s in counts)


def print_saved_scan(scan: dict, out) -> None:
    w = lambda s="": print(s, file=out)  # noqa: E731
    w(f"Lần quét #{scan['id']}: {scan['target']}")
    w(f"Bắt đầu: {scan['started_at']}  Kết thúc: {scan['finished_at']}  Trạng thái: {scan['status']}")
    w(f"Cấu hình: max_depth={scan['max_depth']}, max_pages={scan['max_pages']}")
    w()
    w(f"== Trang ({len(scan['pages'])}) ==")
    for p in scan["pages"]:
        w(f"  [{p['status_code']}] depth={p['depth']} {p['url']}  (form: {len(p['forms'])})")
    w()
    print_issues(scan["findings"], w)
    if scan["findings"]:
        w()
        w("Tổng hợp theo mức độ: " + summarize(f["severity"] for f in scan["findings"]))


# ---------------- các lệnh ----------------
def cmd_scan(args) -> int:
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(message)s")
    if not is_lab_target(args.url):
        print(
            "Từ chối: chỉ được quét localhost hoặc địa chỉ IP nội bộ của lab "
            "(127.0.0.1, 192.168.x.x, 10.x.x.x...). Xem README.",
            file=sys.stderr,
        )
        return 2
    if args.report and Path(args.report).suffix.lower() not in (".html", ".htm", ".pdf"):
        print("Lỗi: file --report phải có đuôi .html hoặc .pdf", file=sys.stderr)
        return 2
    try:
        checks = checks_by_name([c.strip() for c in args.checks.split(",") if c.strip()]) if args.checks else default_checks()
    except ValueError as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 2

    for check in checks:
        if isinstance(check, ActiveCheck):
            check.max_requests = args.max_requests

    try:
        compile_exclude(args.exclude)
    except ValueError as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 2
    bad_seed = [u for u in args.seed_url if not is_lab_target(u)]
    if bad_seed:
        print(f"Từ chối: --seed-url không thuộc lab: {', '.join(bad_seed)}", file=sys.stderr)
        return 2

    headers = {"Cookie": args.cookie} if args.cookie else None
    client = HttpClient(timeout=args.timeout, delay=args.delay, headers=headers)
    engine = Engine(client, checks=checks, max_depth=args.max_depth, max_pages=args.max_pages,
                    exclude=args.exclude, seed_urls=args.seed_url, js_discovery=args.js_discovery)
    result = engine.scan(args.url)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            _write_result(result, args.format, fh)
        print(f"Đã ghi kết quả vào {args.output}", file=sys.stderr)
    else:
        _write_result(result, args.format, sys.stdout)

    scan_id = None
    check_names = [c.name for c in checks]
    if not args.no_save:
        config = {"delay": args.delay, "timeout": args.timeout, "max_requests": args.max_requests,
                  "exclude": args.exclude, "seed_urls": args.seed_url, "js_discovery": args.js_discovery}
        with ScanStore(args.db) as store:
            scan_id = store.save(result, args.max_depth, args.max_pages, check_names, config)
        print(f"Đã lưu lần quét #{scan_id} vào {Path(args.db).resolve()}", file=sys.stderr)
    if args.report:
        source = result if scan_id is None else _load_saved(args.db, scan_id)
        try:
            path = write_report(source, args.report, check_names)
        except (ValueError, RuntimeError) as exc:
            print(f"Lỗi xuất báo cáo: {exc}", file=sys.stderr)
            return 2
        print(f"Đã xuất báo cáo {path.resolve()}", file=sys.stderr)
    return 1 if not result.pages else 0


def _load_saved(db: str, scan_id: int) -> dict:
    with ScanStore(db) as store:
        return store.get_scan(scan_id)


def cmd_report(args) -> int:
    if not Path(args.db).exists():
        print(f"Chưa có CSDL {args.db}.", file=sys.stderr)
        return 1
    scan = _load_saved(args.db, args.scan_id)
    if scan is None:
        print(f"Không có lần quét #{args.scan_id}.", file=sys.stderr)
        return 1
    out = Path(args.output)
    if args.format and out.suffix.lower() != "." + args.format:
        out = out.with_suffix("." + args.format)  # --format thắng đuôi file
    try:
        path = write_report(scan, out)
    except (ValueError, RuntimeError) as exc:
        print(f"Lỗi xuất báo cáo: {exc}", file=sys.stderr)
        return 2
    print(f"Đã xuất báo cáo {path.resolve()}")
    return 0


def _write_result(result: ScanResult, fmt: str, out) -> None:
    if fmt == "json":
        json.dump(result_to_dict(result), out, ensure_ascii=False, indent=2)
        out.write("\n")
    else:
        print_result(result, out)


def cmd_history(args) -> int:
    if not Path(args.db).exists():
        print(f"Chưa có CSDL {args.db} (chưa lưu lần quét nào).")
        return 0
    with ScanStore(args.db) as store:
        scans = store.list_scans(args.limit)
    if not scans:
        print("Chưa có lần quét nào.")
        return 0
    print(f"{'ID':>4}  {'Bắt đầu':19}  {'Trạng thái':10}  {'Trang':>5}  {'Phát hiện':>9}  Mục tiêu")
    for s in scans:
        print(f"{s['id']:>4}  {s['started_at']:19}  {s['status']:10}  {s['page_count']:>5}  "
              f"{s['finding_count']:>9}  {s['target']}")
    return 0


def cmd_show(args) -> int:
    if not Path(args.db).exists():
        print(f"Chưa có CSDL {args.db}.", file=sys.stderr)
        return 1
    with ScanStore(args.db) as store:
        scan = store.get_scan(args.scan_id)
    if scan is None:
        print(f"Không có lần quét #{args.scan_id}.", file=sys.stderr)
        return 1
    if args.format == "json":
        json.dump(scan, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print_saved_scan(scan, sys.stdout)
    return 0


def cmd_checks(args) -> int:
    for name, cls in AVAILABLE_CHECKS.items():
        doc = (cls.__doc__ or sys.modules[cls.__module__].__doc__ or "").strip().splitlines()[0]
        print(f"  {name:12} {doc}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # cho phép viết tắt: python -m scanner <url>
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "scan")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # tránh lỗi mã hóa trên console Windows
    args = build_parser().parse_args(argv)
    return {"scan": cmd_scan, "history": cmd_history, "show": cmd_show, "checks": cmd_checks,
            "report": cmd_report}[args.command](args)
