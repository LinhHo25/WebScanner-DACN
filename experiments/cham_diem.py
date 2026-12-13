"""Chấm điểm kết quả của một công cụ so với ground truth: TP / FP / FN, precision, recall.

    python -X utf8 experiments/cham_diem.py --ket-qua experiments/ket_qua/scanner_dvwa.json
    python -X utf8 experiments/cham_diem.py --ket-qua experiments/ket_qua/zap_dvwa.json --md ket_qua/zap_dvwa_diem.md

Đầu vào: tệp JSON có khóa "chung" (do chay_thuc_nghiem.py hoặc zap/chuyen_doi_zap.py tạo) hoặc chính danh sách chung
{"findings": [...]}. Ground truth mặc định: experiments/ground_truth_dvwa.json.

QUY TẮC KHỚP (cố định, áp dụng như nhau cho mọi công cụ):
 1. Gộp trùng: các phát hiện cùng (lớp, đường dẫn, tham số) là một. Với lớp cấu hình toàn máy chủ
    (missing_security_header, insecure_cookie) khóa chỉ gồm (lớp, tên header/cookie) vì lặp ở mọi trang.
 2. Một phát hiện KHỚP một mục ground truth khi cùng lớp VÀ cùng đường dẫn (bỏ host, query, '/' cuối, không phân biệt hoa/thường;
    mục có path "*" thì bỏ qua đường dẫn) VÀ (mục không có tham số, hoặc tập tham số của phát hiện giao với tập tham số của mục;
    so sánh không phân biệt hoa/thường, tham số tách bằng dấu phẩy).
 3. Mục ground truth kind="chinh": có phát hiện khớp -> TP, không có -> FN. kind="bo_sung" (đã xác minh có thật, không nằm
    trong danh sách chính): khớp -> TP_bo_sung (đúng nhưng không tính vào mẫu số recall). kind="tuy_chon": khớp -> đúng, không khớp -> bỏ qua.
 4. Phát hiện không khớp mục nào -> FP ứng viên. Phải xem tay danh sách này trước khi kết luận (có thể là lỗ hổng thật
    chưa có trong ground truth); báo cáo luôn in danh sách.
 5. precision = (TP + TP_bo_sung + TP_tuy_chon) / (số phát hiện sau gộp trùng); recall = TP / (TP + FN).
    Báo thêm precision "chỉ lớp có trong ground truth": loại các phát hiện thuộc lớp không có mục nào trong ground truth
    (lớp "other" của ZAP: lộ phiên bản máy chủ, bình luận đáng ngờ...) khỏi cả tử số lẫn mẫu số; áp dụng như nhau cho mọi công cụ
    (quy tắc này được chốt trước khi chạy thực nghiệm chính thức). Thêm bảng theo lớp: TP, FN, số phát hiện, đúng, FP.
    In thêm bản "trong phạm vi công cụ" (chỉ tính mục scanner_scope=true): recall giới hạn ở các lớp mà 4 plugin có thể phát hiện.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chung import ORIGIN_LEVEL, norm_params  # noqa: E402


def dedupe(findings: list[dict]) -> list[dict]:
    seen: dict[tuple, dict] = {}
    for f in findings:
        params = tuple(sorted(p.lower() for p in norm_params(f.get("param", ""))))
        key = (f["class"], params) if f["class"] in ORIGIN_LEVEL else (f["class"], f["path"], params)
        seen.setdefault(key, f)
    return list(seen.values())


def matches(f: dict, e: dict) -> bool:
    if f["class"] != e["class"]:
        return False
    if e["path"] != "*" and f["path"] != e["path"].lower().rstrip("/") and f["path"] != (e["path"].lower().rstrip("/") or "/"):
        return False
    if not e["params"]:
        return True
    fp = {p.lower() for p in norm_params(f.get("param", ""))}
    return bool(fp & {p.lower() for p in e["params"]})


def score(findings: list[dict], gt: dict) -> dict:
    flist = dedupe(findings)
    used: set[int] = set()
    rows = []
    counts = {"TP": 0, "FN": 0, "TP_bo_sung": 0, "TP_tuy_chon": 0}
    scope_counts = {"TP": 0, "FN": 0}
    per_class: dict[str, dict] = {}
    for e in gt["entries"]:
        hit = [i for i, f in enumerate(flist) if matches(f, e)]
        used.update(hit)
        kind = e["kind"]
        if kind == "chinh":
            label = "TP" if hit else "FN"
            counts[label] += 1
            if e["scanner_scope"]:
                scope_counts[label] += 1
            pc = per_class.setdefault(e["class"], {"TP": 0, "FN": 0})
            pc[label] += 1
        elif kind == "bo_sung":
            label = "TP_bo_sung" if hit else "-"
            counts["TP_bo_sung"] += bool(hit)
        else:
            label = "TP_tuy_chon" if hit else "-"
            counts["TP_tuy_chon"] += bool(hit)
        rows.append({"id": e["id"], "class": e["class"], "path": e["path"], "params": e["params"],
                     "kind": kind, "scanner_scope": e["scanner_scope"], "ket_qua": label})
    fp = [f for i, f in enumerate(flist) if i not in used]
    correct = len(flist) - len(fp)
    recall = counts["TP"] / (counts["TP"] + counts["FN"]) if counts["TP"] + counts["FN"] else None
    rs = scope_counts["TP"] / (scope_counts["TP"] + scope_counts["FN"]) if scope_counts["TP"] + scope_counts["FN"] else None
    # precision "trong các lớp có ground truth": bỏ các phát hiện thuộc lớp không có mục nào trong ground truth
    # (lớp "other": lộ phiên bản máy chủ, bình luận đáng ngờ...), vì ground truth không nói gì về chúng.
    gt_classes = {e["class"] for e in gt["entries"]}
    in_gt = [(i, f) for i, f in enumerate(flist) if f["class"] in gt_classes]
    in_gt_correct = sum(1 for i, _ in in_gt if i in used)
    # thống kê theo lớp: TP/FN trên mục chính, số phát hiện, số đúng, số FP ứng viên
    by_class: dict[str, dict] = {}
    for c, v in per_class.items():
        by_class.setdefault(c, {"TP": 0, "FN": 0, "phat_hien": 0, "dung": 0, "fp": 0}).update(TP=v["TP"], FN=v["FN"])
    for i, f in enumerate(flist):
        b = by_class.setdefault(f["class"], {"TP": 0, "FN": 0, "phat_hien": 0, "dung": 0, "fp": 0})
        b["phat_hien"] += 1
        b["dung" if i in used else "fp"] += 1
    return {
        "so_phat_hien_sau_gop": len(flist), "dung": correct, "fp_ung_vien": len(fp),
        **counts,
        "precision": correct / len(flist) if flist else None,
        "so_phat_hien_trong_lop_gt": len(in_gt), "dung_trong_lop_gt": in_gt_correct,
        "precision_trong_lop_gt": in_gt_correct / len(in_gt) if in_gt else None,
        "recall": recall, "recall_trong_pham_vi_cong_cu": rs,
        "recall_theo_lop": {c: v["TP"] / (v["TP"] + v["FN"]) for c, v in sorted(per_class.items())},
        "theo_lop": dict(sorted(by_class.items())),
        "chi_tiet": rows, "danh_sach_fp_ung_vien": fp,
    }


def to_markdown(res: dict, tool: str) -> str:
    pct = lambda x: "n/a" if x is None else f"{x * 100:.1f}%"  # noqa: E731
    L = [f"# Điểm của {tool}", "",
         f"- Phát hiện sau gộp trùng: {res['so_phat_hien_sau_gop']}; đúng: {res['dung']}; FP ứng viên: {res['fp_ung_vien']}",
         f"- TP: {res['TP']}, FN: {res['FN']}, TP bổ sung: {res['TP_bo_sung']}, TP tùy chọn: {res['TP_tuy_chon']}",
         f"- Precision (mọi phát hiện): {pct(res['precision'])}; "
         f"Precision (chỉ lớp có trong ground truth): {pct(res['precision_trong_lop_gt'])} "
         f"({res['dung_trong_lop_gt']}/{res['so_phat_hien_trong_lop_gt']})",
         f"- Recall: {pct(res['recall'])}; Recall trong phạm vi công cụ: {pct(res['recall_trong_pham_vi_cong_cu'])}", "",
         "| Lớp | TP | FN | Recall (mục chính) | Phát hiện | Đúng | FP ứng viên |", "|---|---|---|---|---|---|---|"]
    L += [f"| {c} | {v['TP']} | {v['FN']} | {pct(res['recall_theo_lop'].get(c))} | {v['phat_hien']} | {v['dung']} | {v['fp']} |"
          for c, v in res["theo_lop"].items()]
    L += ["", "| Mục ground truth | Lớp | Đường dẫn | Tham số | Loại | Kết quả |", "|---|---|---|---|---|---|"]
    L += [f"| {r['id']} | {r['class']} | {r['path']} | {', '.join(r['params'])} | {r['kind']} | {r['ket_qua']} |"
          for r in res["chi_tiet"] if r["kind"] == "chinh" or r["ket_qua"] != "-"]
    if res["danh_sach_fp_ung_vien"]:
        L += ["", "## FP ứng viên (cần xem tay)", "", "| Lớp | Đường dẫn | Tham số | Tên gốc |", "|---|---|---|---|"]
        L += [f"| {f['class']} | {f['path']} | {f.get('param', '')} | {f.get('name', '')} |" for f in res["danh_sach_fp_ung_vien"]]
    return "\n".join(L) + "\n"


def load_findings(path: Path) -> tuple[str, list[dict]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    common = data.get("chung", data)
    return common.get("tool", path.stem), common["findings"]


def main() -> int:
    ap = argparse.ArgumentParser(description="Chấm điểm TP/FP/FN, precision, recall so với ground truth")
    ap.add_argument("--ket-qua", required=True, type=Path, help="JSON do chay_thuc_nghiem.py hoặc chuyen_doi_zap.py tạo")
    ap.add_argument("--ground-truth", type=Path, default=HERE / "ground_truth_dvwa.json")
    ap.add_argument("--json", type=Path, help="ghi điểm chi tiết ra tệp JSON")
    ap.add_argument("--md", type=Path, help="ghi bảng Markdown")
    args = ap.parse_args()
    gt = json.loads(args.ground_truth.read_text(encoding="utf-8"))
    tool, findings = load_findings(args.ket_qua)
    res = score(findings, gt)
    md = to_markdown(res, tool)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    print(md)
    if args.json:
        args.json.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    if args.md:
        args.md.write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
