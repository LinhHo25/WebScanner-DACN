"""Kiểm tra nhanh trước buổi demo: in danh sách ✓/✗, thoát mã khác 0 nếu có mục BẮT BUỘC thất bại.

    python -X utf8 scripts/kiem_tra_truoc_demo.py            # chạy cả pytest (khoảng 1-2 phút)
    python -X utf8 scripts/kiem_tra_truoc_demo.py --skip-tests

Mục bắt buộc: thư viện Python, pytest (trừ khi --skip-tests), DVWA truy cập được và ở mức Low.
Mục không bắt buộc (hiện ⚠ nếu thiếu): Juice Shop, Web UI đang chạy, font PDF, Docker.
Chỉ gửi request tới 127.0.0.1.
"""

from __future__ import annotations

import argparse
import importlib
import re
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner.scope import is_lab_target  # noqa: E402

TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", re.I)
MODULES = {  # tên import -> gói pip
    "requests": "requests", "bs4": "beautifulsoup4", "lxml": "lxml", "flask": "flask",
    "jinja2": "jinja2", "xhtml2pdf": "xhtml2pdf", "pytest": "pytest", "pypdf": "pypdf",
}
results: list[tuple[str, str, str]] = []  # (trạng thái, tên mục, ghi chú)


def record(ok: bool | None, critical: bool, name: str, note: str = "") -> bool:
    """ok=True -> ✓; ok=False -> ✗ (bắt buộc) hoặc ⚠ (không bắt buộc); ok=None -> bỏ qua (–)."""
    mark = "–" if ok is None else "✓" if ok else ("✗" if critical else "⚠")
    results.append((mark, name, note))
    print(f" {mark} {name}" + (f"  ({note})" if note else ""), flush=True)
    return ok is not False or not critical


def check_modules() -> bool:
    missing = []
    for mod, pkg in MODULES.items():
        try:
            importlib.import_module(mod)
        except ImportError:
            missing.append(pkg)
    return record(not missing, True, "Thư viện Python",
                  "đủ " + str(len(MODULES)) if not missing else "thiếu: " + ", ".join(missing) + " -> pip install -r requirements.txt")


def check_tests(skip: bool) -> bool:
    if skip:
        return record(None, True, "pytest", "bỏ qua theo --skip-tests")
    t0 = time.time()
    p = subprocess.run([sys.executable, "-X", "utf8", "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    last = (p.stdout.strip().splitlines() or ["(không có đầu ra)"])[-1]
    return record(p.returncode == 0, True, "pytest", f"{last}; {time.time() - t0:.0f}s")


def get(url: str, **kw) -> requests.Response | None:
    try:
        return requests.get(url, timeout=6, allow_redirects=False, **kw)
    except requests.RequestException:
        return None


def check_docker() -> bool:
    try:
        p = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return record(False, False, "Docker", "không chạy được lệnh docker")
    names = p.stdout.split()
    return record(p.returncode == 0, False, "Docker đang chạy", ", ".join(names) if p.returncode == 0 else "daemon chưa sẵn sàng")


def check_dvwa(base: str) -> tuple[bool, str]:
    """Truy cập được, đăng nhập admin/password được, và mức Low có lỗi SQL (DVWA đọc mức từ cookie security)."""
    r = get(base + "/login.php")
    if r is None or r.status_code != 200:
        record(False, True, "DVWA truy cập được", f"{base}/login.php không phản hồi -> docker compose -f lab/docker-compose.yml up -d")
        return False, ""
    record(True, True, "DVWA truy cập được", base)
    try:
        s = requests.Session()
        m = TOKEN_RE.search(s.get(base + "/login.php", timeout=8).text)
        resp = s.post(base + "/login.php", data={"username": "admin", "password": "password", "Login": "Login",
                                                 "user_token": m.group(1) if m else ""}, timeout=8)
        logged = "login.php" not in resp.url and s.get(base + "/index.php", timeout=8, allow_redirects=False).status_code == 200
        if not logged:
            record(False, True, "DVWA đăng nhập admin/password", "thất bại: chạy python -X utf8 lab/setup_dvwa.py (tạo CSDL)")
            return False, ""
        record(True, True, "DVWA đăng nhập admin/password")
        s.cookies.set("security", "low")
        page = s.get(base + "/vulnerabilities/sqli/", params={"id": "1'", "Submit": "Submit"}, timeout=8).text
        low = "SQL syntax" in page or "mysqli_sql_exception" in page.lower()
        record(low, True, "DVWA mức Low (SQLi trả lỗi CSDL)",
               "cookie security=low" if low else "không thấy lỗi SQL: chạy lab/setup_dvwa.py --level low")
        cookie = f"PHPSESSID={s.cookies.get('PHPSESSID')}; security=low"
        return low, cookie
    except requests.RequestException as exc:
        record(False, True, "DVWA đăng nhập", f"lỗi mạng: {type(exc).__name__}")
        return False, ""


def check_optional_services(juice: str, web: str) -> None:
    r = get(juice + "/")
    record(r is not None and r.status_code == 200, False, "Juice Shop truy cập được", juice)
    r = get(web + "/")
    record(r is not None and r.status_code == 200, False, "Web UI đang chạy", web if r is not None
           else "chưa chạy: python -X utf8 -m scanner.web (mở ở cửa sổ khác)")
    fonts = [Path(p) for p in ("C:/Windows/Fonts/arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")]
    record(any(f.exists() for f in fonts) or (ROOT / "scanner" / "fonts").is_dir(), False, "Font cho báo cáo PDF")


def main() -> int:
    ap = argparse.ArgumentParser(description="Kiểm tra trước demo (✓/✗)")
    ap.add_argument("--skip-tests", action="store_true", help="không chạy pytest (nhanh hơn)")
    ap.add_argument("--dvwa", default="http://127.0.0.1:8081")
    ap.add_argument("--juice", default="http://127.0.0.1:3000")
    ap.add_argument("--web", default="http://127.0.0.1:5000")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if not all(is_lab_target(u) for u in (args.dvwa, args.juice, args.web)):
        print("Từ chối: chỉ kiểm tra địa chỉ localhost/IP nội bộ.", file=sys.stderr)
        return 2

    print("Kiểm tra trước demo WebScanner-DACN\n")
    ok = check_modules()
    ok &= check_tests(args.skip_tests)
    check_docker()
    dvwa_ok, cookie = check_dvwa(args.dvwa.rstrip("/"))
    ok &= dvwa_ok
    check_optional_services(args.juice.rstrip("/"), args.web.rstrip("/"))

    bad = [n for m, n, _ in results if m == "✗"]
    warn = [n for m, n, _ in results if m == "⚠"]
    print()
    if cookie:
        print("Cookie phiên DVWA mới (dùng cho --cookie):", cookie)
    print(("SẴN SÀNG DEMO" if not bad else "CHƯA SẴN SÀNG: " + "; ".join(bad))
          + (f"  | cảnh báo: {'; '.join(warn)}" if warn else ""))
    if bad and any("DVWA" in n for n in bad):
        print("Phương án dự phòng không cần Docker: python -X utf8 lab/mini_lab.py (xem docs/HUONG_DAN_DEMO.md, mục 8).")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
