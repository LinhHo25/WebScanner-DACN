"""Kiểm thử phần chấm điểm và chuyển đổi của thư mục experiments (không cần Docker hay ZAP)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

EXP = Path(__file__).resolve().parent.parent / "experiments"
sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "zap"))

import cham_diem  # noqa: E402
import chuyen_doi_zap  # noqa: E402
from chung import from_scanner, norm_path  # noqa: E402

GT = json.loads((EXP / "ground_truth_dvwa.json").read_text(encoding="utf-8"))


def f(cls, path, param="", name="x"):
    return {"class": cls, "path": norm_path(path), "param": param, "severity": "HIGH", "name": name, "url": path}


def test_norm_path_and_scanner_mapping():
    assert norm_path("http://dvwa/Vulnerabilities/SQLi/?id=1") == "/vulnerabilities/sqli"
    assert norm_path("http://x") == "/"
    out = from_scanner({"type": "sql-injection", "url": "http://127.0.0.1:8081/vulnerabilities/sqli/?id=1", "param": "id", "severity": "HIGH"})
    assert out["class"] == "sqli" and out["path"] == "/vulnerabilities/sqli"


def test_ground_truth_is_well_formed():
    ids = [e["id"] for e in GT["entries"]]
    assert len(ids) == len(set(ids))
    assert {e["kind"] for e in GT["entries"]} <= {"chinh", "bo_sung", "tuy_chon"}
    assert sum(e["kind"] == "chinh" for e in GT["entries"]) == 22


def test_scoring_tp_fn_fp_and_dedupe():
    findings = [
        f("sqli", "/vulnerabilities/sqli/", "id"),
        f("sqli", "/vulnerabilities/sqli/", "id"),  # trùng -> gộp
        f("xss_reflected", "/vulnerabilities/xss_r/", "name"),
        f("missing_security_header", "/a", "X-Frame-Options"),
        f("missing_security_header", "/b", "X-Frame-Options"),  # header khớp theo tên, không theo URL
        f("sqli", "/khong-co-trong-gt/", "q"),  # FP ứng viên
        f("xss_reflected", "/vulnerabilities/csp/", "include"),  # bổ sung: đúng nhưng không vào mẫu số recall
    ]
    res = cham_diem.score(findings, GT)
    assert res["so_phat_hien_sau_gop"] == 5
    assert res["TP"] == 3 and res["TP_bo_sung"] == 1 and res["fp_ung_vien"] == 1
    assert res["FN"] == 22 - 3
    assert abs(res["precision"] - 4 / 5) < 1e-9 and abs(res["recall"] - 3 / 22) < 1e-9
    assert res["danh_sach_fp_ung_vien"][0]["path"] == "/khong-co-trong-gt"


def test_param_must_intersect_and_empty_gt_param_matches_any():
    entry = {"class": "sqli", "path": "/p", "params": ["id"]}
    assert cham_diem.matches(f("sqli", "/p", "ID"), entry)
    assert not cham_diem.matches(f("sqli", "/p", "other"), entry)
    assert cham_diem.matches(f("directory_listing", "/d/"), {"class": "directory_listing", "path": "/d/", "params": []})
    assert not cham_diem.matches(f("xss_stored", "/p", "id"), entry)  # khác lớp
    stored = {"class": "xss_stored", "path": "/s", "params": ["txtName", "mtxMessage"]}
    assert cham_diem.matches(f("xss_stored", "/s", "mtxMessage"), stored)


def test_markdown_output_lists_fp():
    res = cham_diem.score([f("sqli", "/zzz", "q")], GT)
    md = cham_diem.to_markdown(res, "Công cụ thử")
    assert "FP ứng viên" in md and "/zzz" in md and "Precision (mọi phát hiện): 0.0%" in md


def test_precision_restricted_to_gt_classes_and_per_class_table():
    findings = [
        f("sqli", "/vulnerabilities/sqli/", "id"),           # đúng
        f("sqli", "/khong-co/", "q"),                         # FP, lớp có trong GT
        f("other", "/a", name="Server Leaks Version"),        # lớp ngoài GT
        f("other", "/b", name="Timestamp Disclosure"),        # lớp ngoài GT
    ]
    res = cham_diem.score(findings, GT)
    assert res["so_phat_hien_sau_gop"] == 4 and res["dung"] == 1
    assert abs(res["precision"] - 1 / 4) < 1e-9
    assert res["so_phat_hien_trong_lop_gt"] == 2 and res["dung_trong_lop_gt"] == 1
    assert abs(res["precision_trong_lop_gt"] - 1 / 2) < 1e-9
    t = res["theo_lop"]
    assert t["sqli"]["TP"] == 1 and t["sqli"]["FN"] == 1 and t["sqli"]["fp"] == 1 and t["sqli"]["phat_hien"] == 2
    assert t["other"]["fp"] == 2 and t["other"]["dung"] == 0
    assert "Precision (chỉ lớp có trong ground truth): 50.0% (1/2)" in cham_diem.to_markdown(res, "x")


def test_precision_in_gt_classes_is_none_without_findings():
    res = cham_diem.score([], GT)
    assert res["precision"] is None and res["precision_trong_lop_gt"] is None


def test_zap_alert_mapping():
    cases = {
        "SQL Injection - MySQL": "sqli",
        "Cross Site Scripting (Reflected)": "xss_reflected",
        "Cross Site Scripting (Persistent)": "xss_stored",
        "Cross Site Scripting (DOM Based)": "xss_dom",
        "Directory Browsing": "directory_listing",
        "Cookie No HttpOnly Flag": "insecure_cookie",
        "Remote OS Command Injection": "command_injection",
        "Absence of Anti-CSRF Tokens": "csrf",
        "Something Unknown": "other",
    }
    for name, cls in cases.items():
        assert chuyen_doi_zap.map_alert({"alert": name, "param": "p"})[0] == cls
    assert chuyen_doi_zap.map_alert({"alert": "Missing Anti-clickjacking Header"}) == ("missing_security_header", "X-Frame-Options")
    assert chuyen_doi_zap.map_alert({"alert": "Content Security Policy (CSP) Header Not Set"})[1] == "Content-Security-Policy"


def test_zap_convert_api_and_report_formats():
    api = {"alerts": [{"alert": "SQL Injection", "url": "http://dvwa/vulnerabilities/sqli/?id=1", "param": "id", "risk": "High"}]}
    out = chuyen_doi_zap.convert(api)
    assert out[0]["class"] == "sqli" and out[0]["path"] == "/vulnerabilities/sqli" and out[0]["severity"] == "HIGH"
    report = {"site": [{"alerts": [{"name": "Directory Browsing", "riskdesc": "Medium (High)", "instances": [{"uri": "http://dvwa/config/", "param": ""}]}]}]}
    assert chuyen_doi_zap.convert(report)[0]["class"] == "directory_listing"
    res = cham_diem.score(out, GT)
    assert res["TP"] == 1


def test_juiceshop_ground_truth_is_well_formed_and_scores():
    gt_js = json.loads((EXP / "ground_truth_juiceshop.json").read_text(encoding="utf-8"))
    ids = [e["id"] for e in gt_js["entries"]]
    assert len(ids) == len(set(ids)) and {e["kind"] for e in gt_js["entries"]} <= {"chinh", "bo_sung", "tuy_chon"}
    assert sum(e["kind"] == "chinh" for e in gt_js["entries"]) == 8
    res = cham_diem.score([f("sqli", "/rest/products/search", "q"), f("directory_listing", "/ftp/")], gt_js)
    assert res["TP"] == 2 and res["FN"] == 6 and res["fp_ung_vien"] == 0


def test_dvwa_ground_truth_changes_keep_main_entries_and_log():
    assert sum(e["kind"] == "bo_sung" and e["class"] == "csrf" for e in GT["entries"]) == 7
    assert GT["nhat_ky_thay_doi"][0]["ngay"] == "2026-12-13"
    cookie = f("insecure_cookie", "/vulnerabilities/weak_id/", "dvwaSession")
    assert cham_diem.score([cookie], GT)["TP_bo_sung"] == 1
