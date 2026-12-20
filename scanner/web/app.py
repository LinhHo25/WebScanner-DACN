"""Web UI (Flask) của WebScanner: nhập mục tiêu, theo dõi tiến trình, xem kết quả, lịch sử, tải báo cáo.

Chỉ lắng nghe trên 127.0.0.1. Mọi dữ liệu hiển thị đều qua Jinja2 autoescape (không dùng `|safe`),
vì evidence của phát hiện chứa payload XSS. CSP chặn script/style nội tuyến như một lớp phòng thủ nữa.
"""

from __future__ import annotations

import hmac
import os
import secrets

from flask import (
    Flask, Response, abort, flash, jsonify, redirect, render_template, request, session, url_for,
)

from ..checks import AVAILABLE_CHECKS
from ..grouping import group_findings
from ..report import SEVERITY_ORDER, TYPE_TITLES, render_html, render_pdf
from ..scope import compile_exclude, is_lab_target
from ..storage import ScanStore
from .jobs import JobManager, ScanParams

DEFAULT_DB = "scanner.db"
MAX_SEED_URLS = 20
LIMITS = {  # (nhỏ nhất, lớn nhất) cho các tham số nhập từ form
    "max_depth": (0, 5),
    "max_pages": (1, 500),
    "max_requests": (1, 5000),
    "delay": (0.0, 10.0),
    "timeout": (1.0, 60.0),
}
CHECK_INFO = {
    "headers": "Header bảo mật và cờ cookie (thụ động)",
    "sqli": "SQL Injection (chủ động)",
    "xss": "XSS phản chiếu và lưu trữ (chủ động)",
    "exposed_files": "File nhạy cảm, directory listing, robots.txt (chủ động)",
}


def create_app(db_path: str | None = None, secret_key: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or os.environ.get("WEBSCANNER_DB", DEFAULT_DB)
    app.config["SECRET_KEY"] = secret_key or secrets.token_hex(32)  # khóa ngẫu nhiên mỗi lần chạy
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    jobs = JobManager(app.config["DB_PATH"])
    app.extensions["jobs"] = jobs

    def store() -> ScanStore:
        # mỗi request mở một kết nối mới (sqlite3 không chia sẻ giữa các thread)
        return ScanStore(app.config["DB_PATH"])

    # ---------- CSRF ----------
    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def _check_csrf() -> None:
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
                abort(400, "Thiếu hoặc sai mã CSRF; hãy tải lại trang rồi thử lại.")

    @app.after_request
    def _headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    # ---------- bộ lọc/hàm cho template ----------
    @app.template_filter("sev_class")
    def sev_class(sev: str) -> str:
        return f"sev-{sev}" if sev in SEVERITY_ORDER else "sev-INFO"

    @app.template_filter("type_title")
    def type_title(t: str) -> str:
        return TYPE_TITLES.get(t, t)

    # ---------- trang quét mới ----------
    def _form_defaults() -> dict:
        return {
            "target": "http://127.0.0.1:8000/", "max_depth": 2, "max_pages": 50, "delay": 0,
            "max_requests": 400, "cookie": "", "exclude": "", "seed_urls": "", "js_discovery": False,
            "checks": list(AVAILABLE_CHECKS),
        }

    def _render_index(values: dict, status: int = 200):
        return render_template(
            "index.html", v=values, check_info=CHECK_INFO, checks=list(AVAILABLE_CHECKS),
            limits=LIMITS, running=jobs.running(),
        ), status

    @app.get("/")
    def index():
        return _render_index(_form_defaults())

    def _num(name: str, cast, errors: list[str], label: str):
        raw = (request.form.get(name) or "").strip()
        lo, hi = LIMITS[name]
        try:
            val = cast(raw)
        except ValueError:
            errors.append(f"{label} phải là số.")
            return None
        if not lo <= val <= hi:
            errors.append(f"{label} phải nằm trong khoảng {lo} đến {hi}.")
            return None
        return val

    @app.post("/scan")
    def start_scan():
        f = request.form
        target = (f.get("target") or "").strip()
        selected = [c for c in AVAILABLE_CHECKS if f.get(f"check_{c}")]
        values = {
            "target": target, "max_depth": f.get("max_depth", ""), "max_pages": f.get("max_pages", ""),
            "delay": f.get("delay", ""), "max_requests": f.get("max_requests", ""),
            "cookie": f.get("cookie", ""), "exclude": f.get("exclude", ""), "checks": selected,
            "seed_urls": f.get("seed_urls", ""), "js_discovery": bool(f.get("js_discovery")),
        }
        exclude = [ln.strip() for ln in f.get("exclude", "").splitlines() if ln.strip()]
        if len(exclude) > 20 or len(f.get("exclude", "")) > 2000:
            errors_pre = ["Danh sách loại trừ quá dài (tối đa 20 dòng, 2000 ký tự)."]
        else:
            errors_pre = []
        try:
            compile_exclude(exclude)
        except ValueError as exc:
            errors_pre.append(str(exc))
        errors: list[str] = list(errors_pre)
        seed_urls = [ln.strip() for ln in f.get("seed_urls", "").splitlines() if ln.strip()]
        if len(seed_urls) > MAX_SEED_URLS or len(f.get("seed_urls", "")) > 4000:
            errors.append(f"Danh sách URL xuất phát quá dài (tối đa {MAX_SEED_URLS} dòng, 4000 ký tự).")
        else:
            bad = [u for u in seed_urls if not is_lab_target(u)]
            if bad:
                errors.append("Từ chối: URL xuất phát không thuộc lab (chỉ localhost/IP nội bộ): "
                              + ", ".join(bad[:3]) + (" ..." if len(bad) > 3 else ""))
        if not target:
            errors.append("Hãy nhập URL mục tiêu.")
        elif not is_lab_target(target):
            errors.append(
                "Từ chối: chỉ được quét localhost hoặc địa chỉ IP nội bộ của lab "
                "(127.0.0.1, 192.168.x.x, 10.x.x.x...). Quét website của người khác khi chưa được phép "
                "là vi phạm pháp luật."
            )
        depth = _num("max_depth", int, errors, "Độ sâu crawl")
        pages = _num("max_pages", int, errors, "Số trang tối đa")
        delay = _num("delay", float, errors, "Độ trễ")
        max_req = _num("max_requests", int, errors, "Số request tối đa")
        if not selected:
            errors.append("Hãy chọn ít nhất một plugin kiểm tra.")
        if len(f.get("cookie", "")) > 2000:
            errors.append("Cookie quá dài (tối đa 2000 ký tự).")
        if jobs.running():
            errors.append("Đang có một lần quét chạy; hãy đợi nó xong rồi quét tiếp.")
        if errors:
            for e in errors:
                flash(e, "error")
            return _render_index(values, 400)

        job = jobs.start(ScanParams(
            target=target, max_depth=depth, max_pages=pages, delay=delay, max_requests=max_req,
            cookie=f.get("cookie", "").strip(), exclude=exclude, checks=selected,
            seed_urls=seed_urls, js_discovery=bool(f.get("js_discovery")),
        ))
        return redirect(url_for("job_page", job_id=job.id))

    # ---------- tiến trình ----------
    @app.get("/jobs/<job_id>")
    def job_page(job_id: str):
        job = jobs.get(job_id)
        if job is None:
            abort(404)
        return render_template("job.html", job=job.snapshot())

    @app.get("/jobs/<job_id>/status")
    def job_status(job_id: str):
        job = jobs.get(job_id)
        if job is None:
            return jsonify(error="Không có lần quét này"), 404
        since = request.args.get("since", default=0, type=int)
        snap = job.snapshot(max(since, 0))
        snap["results_url"] = url_for("scan_page", scan_id=job.scan_id) if job.scan_id else None
        return jsonify(snap)

    # ---------- lịch sử ----------
    @app.get("/scans")
    def history():
        with store() as s:
            scans = s.list_scans(200)
        return render_template("history.html", scans=scans)

    @app.post("/scans/<int:scan_id>/delete")
    def delete_scan(scan_id: int):
        with store() as s:
            ok = s.delete_scan(scan_id)
        flash(f"Đã xóa lần quét #{scan_id}." if ok else f"Không có lần quét #{scan_id}.",
              "ok" if ok else "error")
        return redirect(url_for("history"))

    # ---------- kết quả ----------
    def _load(scan_id: int) -> dict:
        with store() as s:
            scan = s.get_scan(scan_id)
        if scan is None:
            abort(404)
        return scan

    @app.get("/scans/<int:scan_id>")
    def scan_page(scan_id: int):
        scan = _load(scan_id)
        # gộp ở tầng hiển thị: cảnh báo cùng một vấn đề thành một dòng (số liệu thô trong CSDL không đổi)
        issues = group_findings(scan["findings"])
        counts = {s: 0 for s in SEVERITY_ORDER}  # số vấn đề theo mức
        warn_counts = {s: 0 for s in SEVERITY_ORDER}  # số cảnh báo theo mức
        for g in issues:
            counts[g["severity"]] = counts.get(g["severity"], 0) + 1
            warn_counts[g["severity"]] = warn_counts.get(g["severity"], 0) + g["count"]
        by_type: dict[str, dict] = {}
        for g in issues:  # issues đã sắp nặng trước nên phần tử đầu của mỗi loại mang mức cao nhất
            t = by_type.setdefault(g["type"], {"type": g["type"], "issues": 0, "count": 0, "top": g["severity"]})
            t["issues"] += 1
            t["count"] += g["count"]
        types = sorted(by_type)
        type_summary = sorted(
            by_type.values(),
            key=lambda d: (SEVERITY_ORDER.index(d["top"]) if d["top"] in SEVERITY_ORDER else 99, -d["count"], d["type"]),
        )
        forms = [(p["url"], fm) for p in scan["pages"] for fm in p["forms"]]
        return render_template(
            "scan.html", scan=scan, counts=counts, warn_counts=warn_counts, issues=issues,
            total_warnings=len(scan["findings"]), types=types, type_summary=type_summary,
            severities=SEVERITY_ORDER, forms=forms,
            check_names=[c for c in scan.get("checks", "").split(",") if c],
        )

    @app.get("/scans/<int:scan_id>/report.html")
    def report_html(scan_id: int):
        body = render_html(_load(scan_id))
        return Response(body, mimetype="text/html", headers={
            "Content-Disposition": f'attachment; filename="bao_cao_{scan_id}.html"'})

    @app.get("/scans/<int:scan_id>/report.pdf")
    def report_pdf(scan_id: int):
        try:
            data = render_pdf(_load(scan_id))
        except RuntimeError as exc:
            abort(500, str(exc))
        return Response(data, mimetype="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="bao_cao_{scan_id}.pdf"'})

    return app
