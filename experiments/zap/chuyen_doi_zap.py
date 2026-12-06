"""Chuyển cảnh báo thô của OWASP ZAP (do chay_zap.py lưu) sang định dạng chung của cham_diem.py.

    python -X utf8 experiments/zap/chuyen_doi_zap.py experiments/ket_qua/zap_dvwa_raw.json -o experiments/ket_qua/zap_dvwa.json

Cũng đọc được báo cáo JSON của zap-baseline.py / zap-full-scan.py (khóa site[].alerts[].instances[]).
Quy tắc ánh xạ nằm trong map_alert (theo tên cảnh báo/CWE); cảnh báo không ánh xạ được có lớp "other" và sẽ
xuất hiện trong danh sách FP ứng viên để xem tay. Chỉ dùng đường dẫn của URL (host trong Docker khác 127.0.0.1).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from chung import norm_path  # noqa: E402

HEADER_BY_NAME = {
    "content security policy (csp) header not set": "Content-Security-Policy",
    "missing anti-clickjacking header": "X-Frame-Options",
    "x-content-type-options header missing": "X-Content-Type-Options",
    "permissions policy header not set": "Permissions-Policy",
    "referrer-policy header not set": "Referrer-Policy",
}
RISK = {"informational": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH"}


def map_alert(a: dict) -> tuple[str, str]:
    """Trả về (lớp chung, tham số) cho một cảnh báo ZAP."""
    name = (a.get("alert") or a.get("name") or "").strip()
    low = name.lower()
    param = a.get("param", "") or ""
    cwe = str(a.get("cweid", ""))
    if low in HEADER_BY_NAME:
        return "missing_security_header", HEADER_BY_NAME[low]
    if low.startswith("sql injection") or cwe == "89":
        return "sqli", param
    if "cross site scripting" in low or cwe == "79":
        if "dom" in low:
            return "xss_dom", param
        if "persistent" in low or "stored" in low:
            return "xss_stored", param
        return "xss_reflected", param
    if low == "directory browsing":
        return "directory_listing", ""
    if low.startswith("cookie no httponly") or low.startswith("cookie without secure") or low.startswith("cookie without samesite") \
            or low.startswith("cookie with samesite"):
        return "insecure_cookie", param
    if "command injection" in low:
        return "command_injection", param
    if "path traversal" in low or "remote file inclusion" in low or "local file inclusion" in low:
        return "file_inclusion", param
    if "anti-csrf" in low:
        return "csrf", ""
    if low.startswith(("hidden file found", "backup file disclosure", "source code disclosure")) or "phpinfo" in low:
        return "exposed_file", ""
    return "other", param


def convert(raw: dict) -> list[dict]:
    items: list[dict] = []
    if "alerts" in raw and "site" not in raw:  # đầu ra của chay_zap.py (API)
        items = raw["alerts"]
    else:  # báo cáo JSON truyền thống
        for site in raw.get("site", []):
            for al in site.get("alerts", []):
                for ins in al.get("instances", [{}]):
                    items.append({"alert": al.get("name") or al.get("alert"), "cweid": al.get("cweid"),
                                  "risk": al.get("riskdesc", "").split(" ")[0], "url": ins.get("uri", ""),
                                  "param": ins.get("param", ""), "pluginId": al.get("pluginid")})
    out = []
    for a in items:
        cls, param = map_alert(a)
        out.append({"class": cls, "path": norm_path(a.get("url", "")), "param": param,
                    "severity": RISK.get(str(a.get("risk", "")).split(" ")[0].lower(), str(a.get("risk", ""))),
                    "name": a.get("alert") or a.get("name") or "", "url": a.get("url", "")})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="ZAP JSON -> định dạng chung cho cham_diem.py")
    ap.add_argument("raw", type=Path)
    ap.add_argument("-o", "--ra", type=Path, required=True)
    args = ap.parse_args()
    raw = json.loads(args.raw.read_text(encoding="utf-8"))
    findings = convert(raw)
    data = {"tool": "OWASP ZAP", "meta": raw.get("meta", {}), "findings": findings}
    args.ra.write_text(json.dumps({"chung": data}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Đã chuyển {len(findings)} cảnh báo -> {args.ra}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
