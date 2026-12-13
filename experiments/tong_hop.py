"""Tổng hợp các tệp điểm (cham_diem.py --json) thành bảng Markdown để đưa vào KET_QUA_THUC_NGHIEM.md.

    python -X utf8 experiments/tong_hop.py --muc-tieu dvwa
    python -X utf8 experiments/tong_hop.py --muc-tieu juiceshop

Đọc experiments/ket_qua/: scanner_<mt>_lan*_diem.json (ba lần chạy), scanner_<mt>.json (metadata), zap_<mt>_diem.json,
zap_<mt>.json. Chỉ in ra màn hình; không sửa số liệu.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

KQ = Path(__file__).resolve().parent / "ket_qua"


def pct(x):
    return "n/a" if x is None else f"{x * 100:.1f}%".replace(".", ",")


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--muc-tieu", required=True, choices=["dvwa", "juiceshop"])
    mt = ap.parse_args().muc_tieu
    runs = sorted(KQ.glob(f"scanner_{mt}_lan*_diem.json"))
    sc = [load(p) for p in runs]
    metas = [load(p.with_name(p.name.replace("_diem", "")))["meta"] for p in runs]
    z = load(KQ / f"zap_{mt}_diem.json")
    zmeta = load(KQ / f"zap_{mt}.json")["chung"]["meta"]
    keys = [("so_phat_hien_sau_gop", "Phát hiện sau gộp trùng"), ("TP", "TP (mục chính)"), ("FN", "FN (mục chính)"),
            ("TP_bo_sung", "TP bổ sung"), ("fp_ung_vien", "FP ứng viên")]
    print("### Ba lần chạy WebScanner\n")
    print("| Lần | Trang | Yêu cầu | Thời gian (s) | Phát hiện thô | " + " | ".join(k[1] for k in keys) + " | Recall | Precision |")
    print("|---|---|---|---|---|" + "---|" * (len(keys) + 2))
    for i, (r, m) in enumerate(zip(sc, metas), 1):
        raw = len(load(runs[i - 1].with_name(runs[i - 1].name.replace("_diem", "")))["chung"]["findings"])
        print(f"| {i} | {m['so_trang']} | {m['so_request']} | {m['thoi_gian_giay']} | {raw} | "
              + " | ".join(str(r[k[0]]) for k in keys) + f" | {pct(r['recall'])} | {pct(r['precision'])} |")
    s = sc[0]
    same = all({k: r[k] for k in ("TP", "FN", "fp_ung_vien", "so_phat_hien_sau_gop")} == {k: s[k] for k in ("TP", "FN", "fp_ung_vien", "so_phat_hien_sau_gop")} for r in sc)
    print(f"\nKết quả chấm điểm giống nhau ở cả {len(sc)} lần: {'có' if same else 'KHÔNG'}\n")
    print("### Tóm tắt hai công cụ (lần 1 của WebScanner)\n")
    print("| Chỉ số | WebScanner | OWASP ZAP |\n|---|---|---|")
    rows = [("Phát hiện sau gộp trùng", "so_phat_hien_sau_gop"), ("TP (mục chính)", "TP"), ("FN (mục chính)", "FN"),
            ("TP bổ sung", "TP_bo_sung"), ("FP ứng viên", "fp_ung_vien")]
    for lab, k in rows:
        print(f"| {lab} | {s[k]} | {z[k]} |")
    for lab, k in [("Precision, mọi phát hiện", "precision"), ("Precision, chỉ lớp có trong ground truth", "precision_trong_lop_gt"),
                   ("Recall (mục chính)", "recall"), ("Recall trong phạm vi công cụ", "recall_trong_pham_vi_cong_cu")]:
        print(f"| {lab} | {pct(s[k])} | {pct(z[k])} |")
    print(f"| Số phát hiện trong lớp có ground truth (đúng/tổng) | {s['dung_trong_lop_gt']}/{s['so_phat_hien_trong_lop_gt']} | "
          f"{z['dung_trong_lop_gt']}/{z['so_phat_hien_trong_lop_gt']} |")
    print("\n### Theo lớp (mục chính: TP/FN; phát hiện: đúng/FP ứng viên)\n")
    print("| Lớp | WebScanner TP/FN | WebScanner đúng/FP | ZAP TP/FN | ZAP đúng/FP |\n|---|---|---|---|---|")
    for c in sorted(set(s["theo_lop"]) | set(z["theo_lop"])):
        a = s["theo_lop"].get(c, {"TP": 0, "FN": 0, "dung": 0, "fp": 0})
        b = z["theo_lop"].get(c, {"TP": 0, "FN": 0, "dung": 0, "fp": 0})
        print(f"| {c} | {a['TP']}/{a['FN']} | {a['dung']}/{a['fp']} | {b['TP']}/{b['FN']} | {b['dung']}/{b['fp']} |")
    print("\n### Metadata ZAP\n")
    print(json.dumps({k: v for k, v in zmeta.items()}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
