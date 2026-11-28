"""Cài đặt DVWA tự động cho lab và in cookie dùng cho công cụ quét.

Các bước (giống thao tác tay trên trình duyệt):
  1. GET /setup.php, lấy user_token rồi POST create_db (tạo/đặt lại CSDL).
  2. Đăng nhập /login.php bằng admin/password (kèm user_token).
  3. Đặt mức bảo mật (mặc định low) tại /security.php (kèm user_token).
  4. In ra chuỗi cookie "PHPSESSID=...; security=low" để truyền cho `--cookie`.

Chạy:   python lab/setup_dvwa.py [--url http://127.0.0.1:8081] [--level low]
Dùng trong PowerShell:   $c = python lab/setup_dvwa.py --quiet ; python -m scanner scan ... --cookie $c

Chỉ cho phép địa chỉ localhost/IP nội bộ. Có thể chạy lại nhiều lần (mỗi lần tạo lại CSDL
và phiên đăng nhập mới, nên guestbook bị XSS lưu trữ làm bẩn cũng được xóa sạch).
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scanner.scope import is_lab_target  # noqa: E402

TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", re.I)


def _token(html: str) -> str:
    m = TOKEN_RE.search(html)
    if not m:
        raise RuntimeError("Không tìm thấy user_token trong trang (DVWA chưa sẵn sàng?).")
    return m.group(1)


def wait_ready(base: str, timeout: float = 90.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if requests.get(base + "/login.php", timeout=5).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(1)
    raise RuntimeError(f"DVWA không phản hồi tại {base} sau {timeout:.0f}s.")


def setup_dvwa(base: str, level: str = "low", user: str = "admin", password: str = "password") -> str:
    """Cài DVWA, đăng nhập, đặt mức bảo mật; trả về chuỗi cookie cho scanner."""
    base = base.rstrip("/")
    wait_ready(base)
    s = requests.Session()

    r = s.get(base + "/setup.php", timeout=15)
    s.post(base + "/setup.php", data={"create_db": "Create / Reset Database", "user_token": _token(r.text)}, timeout=60)

    r = s.get(base + "/login.php", timeout=15)
    r = s.post(base + "/login.php", data={"username": user, "password": password, "Login": "Login",
                                          "user_token": _token(r.text)}, timeout=15)
    if "login.php" in r.url:
        raise RuntimeError("Đăng nhập DVWA thất bại (sai tài khoản hoặc CSDL chưa được tạo).")

    r = s.get(base + "/security.php", timeout=15)
    s.post(base + "/security.php", data={"security": level, "seclev_submit": "Submit",
                                         "user_token": _token(r.text)}, timeout=15)

    # xác nhận phiên còn đăng nhập và mức bảo mật đã đổi
    cookies = {c.name: c.value for c in s.cookies}
    if cookies.get("security") != level:
        raise RuntimeError(f"Không đặt được security={level} (cookie hiện tại: {cookies}).")
    check = s.get(base + "/index.php", timeout=15, allow_redirects=False)
    if check.status_code != 200:
        raise RuntimeError("Phiên sau khi cài đặt không còn đăng nhập.")
    return f"PHPSESSID={cookies['PHPSESSID']}; security={cookies['security']}"


def main() -> int:
    p = argparse.ArgumentParser(description="Cài đặt DVWA cho lab và in cookie cho scanner")
    p.add_argument("--url", default="http://127.0.0.1:8081", help="địa chỉ DVWA (mặc định http://127.0.0.1:8081)")
    p.add_argument("--level", default="low", choices=["low", "medium", "high", "impossible"])
    p.add_argument("--quiet", action="store_true", help="chỉ in chuỗi cookie")
    args = p.parse_args()
    if not is_lab_target(args.url):
        print("Từ chối: chỉ cài đặt DVWA trên localhost hoặc IP nội bộ.", file=sys.stderr)
        return 2
    try:
        cookie = setup_dvwa(args.url, args.level)
    except (RuntimeError, requests.RequestException) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1
    if not args.quiet:
        print("Đã cài đặt DVWA, đăng nhập admin/password, đặt mức bảo mật:", args.level)
        print("Cookie cho scanner (--cookie):")
    print(cookie)
    return 0


if __name__ == "__main__":
    sys.exit(main())
