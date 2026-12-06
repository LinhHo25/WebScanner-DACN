"""Chạy WebScanner với cấu hình CỐ ĐỊNH trên một mục tiêu lab và lưu kết quả JSON để chấm điểm.

    python -X utf8 experiments/chay_thuc_nghiem.py --muc-tieu dvwa
    python -X utf8 experiments/chay_thuc_nghiem.py --muc-tieu juiceshop
    python -X utf8 experiments/chay_thuc_nghiem.py --muc-tieu dvwa --ra experiments/ket_qua/scanner_dvwa_low.json

Cấu hình cố định cho từng mục tiêu nằm trong PROFILES (không đổi giữa các lần chạy để so sánh công bằng).
DVWA: tự đăng nhập bằng lab/setup_dvwa.py (tạo lại CSDL, mức Low) rồi quét với cookie phiên đó.
Tệp ra có hai phần: "ket_qua_goc" (đầu ra của scanner) và "chung" (định dạng cho cham_diem.py).
Chỉ gửi request tới localhost/IP nội bộ.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from chung import scanner_result_to_common  # noqa: E402
from scanner import __version__  # noqa: E402
from scanner.cli import result_to_dict  # noqa: E402
from scanner.engine import Engine  # noqa: E402
from scanner.checks import ActiveCheck, default_checks  # noqa: E402
from scanner.http_client import HttpClient  # noqa: E402
from scanner.scope import is_lab_target  # noqa: E402

PROFILES = {
    "dvwa": {
        "url": "http://127.0.0.1:8081/", "login": True, "level": "low",
        "max_depth": 3, "max_pages": 80, "delay": 0.05, "timeout": 10.0, "max_requests": 400,
        "exclude": [r"setup\.php|security\.php|logout"], "seed_urls": [], "js_discovery": False,
    },
    "juiceshop": {
        "url": "http://127.0.0.1:3000/", "login": False,
        "max_depth": 3, "max_pages": 80, "delay": 0.0, "timeout": 10.0, "max_requests": 400,
        "exclude": [], "seed_urls": [], "js_discovery": True,
    },
}


def run(name: str) -> dict:
    prof = dict(PROFILES[name])
    if not is_lab_target(prof["url"]):
        raise SystemExit("Từ chối: không phải mục tiêu lab.")
    cookie = None
    if prof.get("login"):
        from setup_dvwa import setup_dvwa  # tạo lại CSDL DVWA và đăng nhập, trả về chuỗi cookie

        cookie = setup_dvwa(prof["url"].rstrip("/"), prof["level"])
    checks = default_checks()
    for c in checks:
        if isinstance(c, ActiveCheck):
            c.max_requests = prof["max_requests"]
    client = HttpClient(timeout=prof["timeout"], delay=prof["delay"], headers={"Cookie": cookie} if cookie else None)
    engine = Engine(client, checks=checks, max_depth=prof["max_depth"], max_pages=prof["max_pages"],
                    exclude=prof["exclude"], seed_urls=prof["seed_urls"], js_discovery=prof["js_discovery"])
    t0 = time.perf_counter()
    result = engine.scan(prof["url"])
    seconds = round(time.perf_counter() - t0, 1)
    raw = result_to_dict(result)
    meta = {"cong_cu": "WebScanner-DACN " + __version__, "muc_tieu": name, "url": prof["url"],
            "cau_hinh": {k: v for k, v in prof.items() if k not in ("url",)},
            "ngay_chay": datetime.now().isoformat(timespec="seconds"), "thoi_gian_giay": seconds,
            "so_request": result.request_count, "so_trang": len(result.pages)}
    return {"meta": meta, "ket_qua_goc": raw, "chung": scanner_result_to_common(raw, meta)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Chạy WebScanner với cấu hình cố định để thực nghiệm")
    ap.add_argument("--muc-tieu", choices=sorted(PROFILES), required=True)
    ap.add_argument("--ra", help="tệp JSON kết quả (mặc định experiments/ket_qua/scanner_<muc-tieu>.json)")
    args = ap.parse_args()
    out = Path(args.ra) if args.ra else Path(__file__).parent / "ket_qua" / f"scanner_{args.muc_tieu}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    data = run(args.muc_tieu)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    m = data["meta"]
    print(f"Đã lưu {out}: {m['so_trang']} trang, {len(data['chung']['findings'])} phát hiện, "
          f"{m['so_request']} request, {m['thoi_gian_giay']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
