"""Xuất báo cáo HTML / PDF từ một lần quét.

Nguồn dữ liệu: dict của `ScanStore.get_scan` hoặc một `ScanResult` vừa quét xong.
Báo cáo dựng từ mẫu Jinja2 `templates/report.html` với autoescape BẬT: evidence của phát hiện
chứa payload XSS (ví dụ `<script>`) nên mọi giá trị đều phải được escape, báo cáo không bao giờ
được thực thi payload. PDF dựng từ chính HTML đó bằng xhtml2pdf (thuần Python, không cần GTK).
"""

from __future__ import annotations

import io
import logging
import re
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup

from . import USER_AGENT, __version__
from .engine import ScanResult
from .grouping import group_findings

log = logging.getLogger(__name__)

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_RANK = {s: len(SEVERITY_ORDER) - i for i, s in enumerate(SEVERITY_ORDER)}

# Tên hiển thị tiếng Việt cho từng loại phát hiện
TYPE_TITLES = {
    "sql-injection": "SQL Injection",
    "xss-reflected": "XSS phản chiếu (Reflected XSS)",
    "xss-stored": "XSS lưu trữ (Stored XSS)",
    "missing-security-header": "Thiếu header bảo mật",
    "insecure-cookie": "Cookie thiếu cờ bảo mật",
    "exposed-file": "File/đường dẫn nhạy cảm bị lộ",
    "directory-listing": "Bật liệt kê thư mục (Directory listing)",
    "robots-txt": "robots.txt tiết lộ đường dẫn",
}

# Font TTF có đủ glyph tiếng Việt, thử lần lượt (Windows, Linux, thư mục fonts/ của dự án)
_FONT_CANDIDATES = [
    ("arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf"),
    ("tahoma.ttf", "tahomabd.ttf", "tahoma.ttf", "tahomabd.ttf"),
    ("times.ttf", "timesbd.ttf", "timesi.ttf", "timesbi.ttf"),
    ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf", "DejaVuSans-BoldOblique.ttf"),
]
_FONT_DIRS = [
    Path("C:/Windows/Fonts"),
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/truetype/msttcorefonts"),
    Path("/Library/Fonts"),
    Path(__file__).resolve().parent / "fonts",
]


# ---------------- chuẩn hóa dữ liệu ----------------
def _iso(dt: datetime | str | None) -> str:
    if isinstance(dt, datetime):
        return dt.isoformat(timespec="seconds").replace("T", " ")
    return (dt or "").replace("T", " ")


def normalize_scan(source: dict | ScanResult, checks: list[str] | None = None) -> dict:
    """Đưa ScanResult hoặc dict đã lưu về cùng một dạng dict."""
    if isinstance(source, ScanResult):
        scan = {
            "id": None,
            "target": source.target,
            "started_at": _iso(source.started_at),
            "finished_at": _iso(source.finished_at),
            "status": "done" if source.pages else "failed",
            "max_depth": None,
            "max_pages": None,
            "checks": ",".join(checks or []),
            "config": {},
            "errors": list(source.errors),
            "pages": [
                {
                    "url": p.url, "status_code": p.status_code, "depth": p.depth,
                    "content_type": p.content_type,
                    "forms": [
                        {"action": f.action, "method": f.method,
                         "inputs": [{"name": i.name, "type": i.type, "value": i.value} for i in f.inputs]}
                        for f in p.forms
                    ],
                }
                for p in source.pages
            ],
            "findings": [f.to_dict() for f in source.findings],
        }
        return scan
    scan = dict(source)
    scan["started_at"] = _iso(scan.get("started_at"))
    scan["finished_at"] = _iso(scan.get("finished_at"))
    scan.setdefault("errors", [])
    scan.setdefault("config", {})
    scan.setdefault("checks", "")
    return scan


def build_context(source: dict | ScanResult, checks: list[str] | None = None) -> dict:
    scan = normalize_scan(source, checks)
    findings = sorted(
        scan.get("findings", []),
        key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["type"], f["url"], f["param"]),
    )
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    # gộp ở tầng hiển thị: các cảnh báo cùng một vấn đề thành một dòng (xem scanner/grouping.py)
    issues = group_findings(findings)
    issue_counts = {s: 0 for s in SEVERITY_ORDER}
    for i in issues:
        issue_counts[i["severity"]] = issue_counts.get(i["severity"], 0) + 1

    groups: dict[str, dict] = {}
    for i in issues:  # issues đã sắp nặng trước nên nhóm đầu tiên của mỗi loại mang mức cao nhất
        g = groups.setdefault(i["type"], {
            "type": i["type"], "title": TYPE_TITLES.get(i["type"], i["type"]),
            "findings": [], "issues": [], "top_severity": i["severity"],
        })
        g["issues"].append(i)
        g["findings"].extend(i["findings"])
    group_list = sorted(groups.values(), key=lambda g: (-SEVERITY_RANK.get(g["top_severity"], 0), g["type"]))

    pages = scan.get("pages", [])
    forms = [(p["url"], f) for p in pages for f in p.get("forms", [])]
    check_names = [c for c in (scan.get("checks") or "").split(",") if c]
    cfg = scan.get("config") or {}
    parts = []
    if scan.get("max_depth") is not None:
        parts.append(f"độ sâu crawl tối đa {scan['max_depth']}")
    if scan.get("max_pages") is not None:
        parts.append(f"tối đa {scan['max_pages']} trang")
    if "delay" in cfg:
        parts.append(f"nghỉ {cfg['delay']} giây giữa hai request")
    if "max_requests" in cfg:
        parts.append(f"tối đa {cfg['max_requests']} request cho mỗi plugin chủ động")
    return {
        "config_text": "; ".join(parts) or "(không ghi lại)",
        "tool": USER_AGENT,
        "version": __version__,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan": scan,
        "check_names": check_names,
        "config": cfg,
        "findings": findings,
        "total_findings": len(findings),
        "total_issues": len(issues),
        "issues": issues,
        "severity_counts": [(s, counts[s]) for s in SEVERITY_ORDER],
        "severity_rows": [(s, issue_counts[s], counts[s]) for s in SEVERITY_ORDER],
        "groups": group_list,
        "pages": pages,
        "forms": forms,
        "errors": scan.get("errors") or [],
    }


# ---------------- HTML ----------------
def _wrap_long(text: str, width: int = 70) -> str:
    """Chèn khoảng trắng vào chuỗi quá dài không có dấu cách (xhtml2pdf không tự ngắt từ)."""
    return re.sub(r"(\S{%d})(?=\S)" % width, r"\1 ", text or "")


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=True,  # BẮT BUỘC: evidence có thể chứa <script>
    )
    env.filters["wrap_long"] = _wrap_long
    return env


def render_html(source: dict | ScanResult, checks: list[str] | None = None, pdf: bool = False) -> str:
    ctx = build_context(source, checks)
    ctx["pdf"] = pdf
    fonts = find_vietnamese_font() if pdf else None
    if pdf and fonts is None:
        log.warning("Không tìm thấy font TTF có tiếng Việt; PDF dùng Helvetica, dấu có thể hiển thị sai. "
                    "Hãy đặt arial.ttf (hoặc DejaVuSans.ttf) vào scanner/fonts/.")
    ctx["pdf_font"] = "ReportFont" if fonts else "Helvetica"
    # CSS tự sinh từ đường dẫn font cục bộ (không chứa dữ liệu quét) nên đánh dấu an toàn
    ctx["font_css"] = Markup(font_face_css(fonts)) if fonts else ""
    return _env().get_template("report.html").render(**ctx)


# ---------------- PDF ----------------
def find_vietnamese_font() -> tuple[Path, Path, Path, Path] | None:
    """Tìm bộ font (thường, đậm, nghiêng, đậm nghiêng) có glyph tiếng Việt."""
    for names in _FONT_CANDIDATES:
        for d in _FONT_DIRS:
            files = [d / n for n in names]
            if all(f.exists() for f in files):
                return tuple(files)  # type: ignore[return-value]
    return None


def font_face_css(fonts: tuple[Path, Path, Path, Path]) -> str:
    regular, bold, italic, bold_italic = (f.as_posix() for f in fonts)
    rules = [
        ("", regular),
        ("font-weight: bold;", bold),
        ("font-style: italic;", italic),
        ("font-weight: bold; font-style: italic;", bold_italic),
    ]
    return " ".join(
        '@font-face { font-family: ReportFont; %s src: url("%s"); }' % (style, path)
        for style, path in rules
    )


def render_pdf(source: dict | ScanResult, checks: list[str] | None = None) -> bytes:
    from xhtml2pdf import pisa

    from xhtml2pdf.config.resources import ResourceAccessPolicy, use_policy

    html = render_html(source, checks, pdf=True)
    fonts = find_vietnamese_font()
    # xhtml2pdf chỉ cho đọc file trong thư mục hiện tại; cho phép thêm đúng thư mục chứa font
    policy = ResourceAccessPolicy(extra_roots=(fonts[0].parent,) if fonts else ())
    buf = io.BytesIO()
    with use_policy(policy):
        result = pisa.CreatePDF(html, dest=buf, encoding="utf-8")
    if result.err:
        raise RuntimeError(f"Không tạo được PDF ({result.err} lỗi)")
    return buf.getvalue()


def write_report(source: dict | ScanResult, path: str | Path, checks: list[str] | None = None) -> Path:
    """Ghi báo cáo ra file; định dạng chọn theo đuôi file (.html hoặc .pdf)."""
    path = Path(path)
    ext = path.suffix.lower()
    if ext == ".pdf":
        path.write_bytes(render_pdf(source, checks))
    elif ext in (".html", ".htm"):
        path.write_text(render_html(source, checks), encoding="utf-8")
    else:
        raise ValueError("Đuôi file báo cáo phải là .html hoặc .pdf")
    return path
