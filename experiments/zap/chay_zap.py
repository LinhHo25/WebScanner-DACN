"""Chạy OWASP ZAP (Docker, chế độ daemon + API) trên mục tiêu lab và lưu cảnh báo thô ra JSON.

    python -X utf8 experiments/zap/chay_zap.py --muc-tieu dvwa --phut-spider 3 --phut-active 15
    python -X utf8 experiments/zap/chay_zap.py --muc-tieu juiceshop --phut-active 10 --ra experiments/ket_qua/zap_juiceshop_raw.json

Vì sao dùng API thay cho zap-full-scan.py: gói zap-*.py chỉ ghi báo cáo khi chạy xong hẳn, còn đặt giới hạn thời gian
cho active scan bằng API thì hết giờ vẫn lấy được cảnh báo đã có (kết quả "một phần", được ghi rõ trong meta).

Cách chạy: container ZAP tham gia mạng Docker `lab_default` của docker-compose nên gọi DVWA/Juice Shop bằng tên dịch vụ
(`http://dvwa/`, `http://juiceshop:3000/`); cổng API của ZAP chỉ mở trên 127.0.0.1:8090 và có api key ngẫu nhiên.
DVWA cần đăng nhập: dùng lab/setup_dvwa.py lấy cookie, rồi nạp vào ZAP bằng luật Replacer (thêm header Cookie vào mọi request),
đồng thời loại trừ logout/setup.php/security.php giống cấu hình của WebScanner.
Giới hạn: không dùng ngữ cảnh đăng nhập tự động, không bật AJAX spider (để so sánh công bằng với crawler HTML của nhóm; Juice Shop
vì vậy bị ZAP spider thường duyệt hạn chế như crawler của nhóm), dùng chính sách quét mặc định của ZAP.
Chỉ chạy trên hai mục tiêu lab trong PROFILES.
"""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "lab"))

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
NAME = "zap-thuc-nghiem"
NETWORK = "lab_default"
API = "http://127.0.0.1:8090"
PROFILES = {
    "dvwa": {"target": "http://dvwa/", "setup_url": "http://127.0.0.1:8081", "login": True,
             "exclude": [r".*logout.*", r".*setup\.php.*", r".*security\.php.*"]},
    "juiceshop": {"target": "http://juiceshop:3000/", "login": False, "exclude": [r".*logout.*"]},
}


class Zap:
    def __init__(self, key: str) -> None:
        self.key = key

    def call(self, path: str, **params):
        r = requests.get(f"{API}/JSON/{path}/", params={"apikey": self.key, **params}, timeout=60)
        r.raise_for_status()
        return r.json()


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def start_zap(key: str) -> None:
    docker("rm", "-f", NAME, check=False)
    docker("run", "-d", "--name", NAME, "--network", NETWORK, "-p", "127.0.0.1:8090:8090", IMAGE, "zap.sh", "-daemon",
           "-host", "0.0.0.0", "-port", "8090", "-config", f"api.key={key}",
           "-config", "api.addrs.addr.name=.*", "-config", "api.addrs.addr.regex=true")
    zap = Zap(key)
    for _ in range(120):  # chờ tối đa ~4 phút
        try:
            zap.call("core/view/version")
            return
        except requests.RequestException:
            time.sleep(2)
    raise RuntimeError("ZAP không khởi động được trong 4 phút (xem: docker logs " + NAME + ")")


def wait(zap: Zap, path: str, key: str, scan_id: str, deadline: float, label: str) -> bool:
    """Chờ tiến trình đạt 100%; trả về False nếu hết giờ."""
    last = -1
    while time.time() < deadline:
        pct = int(zap.call(path, scanId=scan_id)[key])
        if pct != last:
            print(f"  {label}: {pct}%", flush=True)
            last = pct
        if pct >= 100:
            return True
        time.sleep(5)
    return False


def collect_alerts(zap: Zap, base: str) -> list[dict]:
    alerts: list[dict] = []
    start = 0
    while True:
        chunk = zap.call("core/view/alerts", baseurl=base, start=start, count=500)["alerts"]
        alerts += chunk
        if len(chunk) < 500:
            return alerts
        start += 500


def main() -> int:
    ap = argparse.ArgumentParser(description="Chạy OWASP ZAP trên mục tiêu lab")
    ap.add_argument("--muc-tieu", choices=sorted(PROFILES), required=True)
    ap.add_argument("--phut-spider", type=float, default=3.0, help="thời gian spider tối đa (phút)")
    ap.add_argument("--phut-active", type=float, default=15.0, help="thời gian active scan tối đa (phút)")
    ap.add_argument("--ra", type=Path, help="tệp JSON thô (mặc định experiments/ket_qua/zap_<muc-tieu>_raw.json)")
    ap.add_argument("--giu-container", action="store_true", help="không xóa container khi xong (để gỡ lỗi)")
    args = ap.parse_args()
    prof = PROFILES[args.muc_tieu]
    out = args.ra or ROOT / "experiments" / "ket_qua" / f"zap_{args.muc_tieu}_raw.json"
    out.parent.mkdir(parents=True, exist_ok=True)

    if docker("network", "inspect", NETWORK, check=False).returncode != 0:
        print(f"Chưa có mạng Docker {NETWORK}: chạy `docker compose -f lab/docker-compose.yml up -d` trước.", file=sys.stderr)
        return 1
    cookie = None
    if prof["login"]:
        from setup_dvwa import setup_dvwa

        cookie = setup_dvwa(prof["setup_url"], "low")

    key = secrets.token_hex(16)
    t_start = time.time()
    partial = {"spider": False, "active": False}
    pct_cut = 100
    try:
        print("Khởi động ZAP...", flush=True)
        start_zap(key)
        zap = Zap(key)
        version = zap.call("core/view/version")["version"]
        print("ZAP", version, flush=True)
        if cookie:
            zap.call("replacer/action/addRule", description="phien-dvwa", enabled="true", matchType="REQ_HEADER",
                     matchRegex="false", matchString="Cookie", replacement=cookie, initiators="")
        for rx in prof["exclude"]:
            zap.call("core/action/excludeFromProxy", regex=rx)
            zap.call("spider/action/excludeFromScan", regex=rx)
            zap.call("ascan/action/excludeFromScan", regex=rx)

        target = prof["target"]
        print("Spider...", flush=True)
        sid = zap.call("spider/action/scan", url=target, recurse="true")["scan"]
        if not wait(zap, "spider/view/status", "status", sid, time.time() + args.phut_spider * 60, "spider"):
            zap.call("spider/action/stop", scanId=sid)
            partial["spider"] = True
        while int(zap.call("pscan/view/recordsToScan")["recordsToScan"]) > 0:
            time.sleep(2)

        print("Active scan...", flush=True)
        aid = zap.call("ascan/action/scan", url=target, recurse="true")["scan"]
        if not wait(zap, "ascan/view/status", "status", aid, time.time() + args.phut_active * 60, "active"):
            pct_cut = int(zap.call("ascan/view/status", scanId=aid)["status"])  # đọc TRƯỚC khi dừng (sau stop ZAP báo 100%)
            zap.call("ascan/action/stop", scanId=aid)
            partial["active"] = True
        time.sleep(3)
        pct_final = pct_cut if partial["active"] else 100
        alerts = collect_alerts(zap, target.rstrip("/"))
        urls = zap.call("core/view/urls", baseurl=target.rstrip("/")).get("urls", [])
        n_msgs = int(zap.call("core/view/numberOfMessages", baseurl=target.rstrip("/"))["numberOfMessages"])  # spider + active scan
        meta = {"cong_cu": "OWASP ZAP " + version, "image": IMAGE, "muc_tieu": args.muc_tieu, "target_trong_docker": target,
                "ngay_chay": datetime.now().isoformat(timespec="seconds"), "thoi_gian_giay": round(time.time() - t_start, 1),
                "gioi_han_phut": {"spider": args.phut_spider, "active": args.phut_active},
                "bi_cat_do_het_gio": partial, "so_url_zap_thay": len(urls), "so_request_zap": n_msgs, "active_tien_do_phan_tram": pct_final, "dang_nhap_bang_cookie": bool(cookie),
                "loai_tru": prof["exclude"], "ajax_spider": False, "chinh_sach_quet": "mặc định"}
        out.write_text(json.dumps({"meta": meta, "alerts": alerts}, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"Đã lưu {out}: {len(alerts)} cảnh báo, {len(urls)} URL, {meta['thoi_gian_giay']}s, bị cắt: {partial}")
        return 0
    finally:
        if not args.giu_container:
            docker("rm", "-f", NAME, check=False)


if __name__ == "__main__":
    sys.exit(main())
