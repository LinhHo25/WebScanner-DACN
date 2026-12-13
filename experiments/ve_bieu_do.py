"""Vẽ biểu đồ so sánh số mục ground truth được phát hiện theo lớp lỗ hổng giữa hai công cụ (đen trắng, in được).

    python -X utf8 experiments/ve_bieu_do.py --scanner experiments/ket_qua/scanner_dvwa_diem.json \
        --zap experiments/ket_qua/zap_dvwa_diem.json --ra experiments/ket_qua/bieu_do_dvwa_theo_lop.png

Đầu vào là tệp điểm JSON do cham_diem.py --json tạo. Chỉ vẽ các mục "chính" (TP trên tổng TP+FN của từng lớp).
Cần matplotlib (chỉ dùng cho bước vẽ này, không thuộc requirements.txt của chương trình quét).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

TEN_LOP = {
    "sqli": "SQL Injection", "xss_reflected": "XSS phản chiếu", "xss_stored": "XSS lưu trữ", "xss_dom": "XSS DOM",
    "command_injection": "Command injection", "file_inclusion": "File inclusion", "csrf": "CSRF",
    "directory_listing": "Directory listing", "exposed_file": "Tệp bị lộ", "robots_txt": "robots.txt",
    "missing_security_header": "Thiếu tiêu đề bảo mật", "insecure_cookie": "Cookie thiếu cờ",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanner", required=True, type=Path)
    ap.add_argument("--zap", required=True, type=Path)
    ap.add_argument("--ra", required=True, type=Path)
    ap.add_argument("--tieu-de", default="Số mục ground truth được phát hiện theo lớp lỗ hổng (DVWA mức Low)")
    args = ap.parse_args()
    s = json.loads(args.scanner.read_text(encoding="utf-8"))["theo_lop"]
    z = json.loads(args.zap.read_text(encoding="utf-8"))["theo_lop"]
    classes = [c for c in TEN_LOP if (c in s and s[c]["TP"] + s[c]["FN"]) or (c in z and z[c]["TP"] + z[c]["FN"])]
    total = {c: max((t[c]["TP"] + t[c]["FN"]) for t in (s, z) if c in t) for c in classes}
    plt.rcParams["font.family"] = "Times New Roman"
    plt.rcParams["font.size"] = 11
    fig, ax = plt.subplots(figsize=(7.5, 4.6))
    h = 0.38
    ys = range(len(classes))
    ax.barh([y + h / 2 for y in ys], [total[c] for c in classes], height=2 * h, color="white", edgecolor="#bbbbbb",
            linestyle="--", label="Tổng số mục trong ground truth")
    ax.barh([y + h / 2 - h / 2 for y in ys], [s.get(c, {"TP": 0})["TP"] for c in classes], height=h, color="#444444",
            edgecolor="black", label="WebScanner-DACN")
    ax.barh([y + h / 2 + h / 2 for y in ys], [z.get(c, {"TP": 0})["TP"] for c in classes], height=h, color="white",
            edgecolor="black", hatch="///", label="OWASP ZAP")
    ax.set_yticks([y + h / 2 for y in ys])
    ax.set_yticklabels([TEN_LOP[c] for c in classes])
    ax.invert_yaxis()
    ax.set_xlabel("Số mục ground truth được phát hiện (TP)")
    ax.set_xticks(range(0, max(total.values()) + 1))
    ax.legend(loc="center right", fontsize=9, frameon=False)
    ax.grid(axis="x", linestyle=":", color="#cccccc")
    ax.set_axisbelow(True)
    fig.tight_layout()
    args.ra.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.ra, dpi=200)
    print("Đã lưu", args.ra)


if __name__ == "__main__":
    main()
