"""Phát hiện SQL Injection (nhóm Injection): dựa trên lỗi CSDL và dựa trên so sánh đúng/sai.

Chỉ dùng payload không phá hủy (ký tự nháy, AND 1=1 / AND 1=2). Không dùng time-based,
UNION, stacked query hay lệnh hệ điều hành.
"""

from __future__ import annotations

import difflib
import html
import re
from urllib.parse import quote, quote_plus

from ..injection import DEFAULT_TEXT, InjectionPoint, build_points
from ..models import Finding, Page, Severity
from .base import ActiveCheck

SQLI = "sql-injection"

# Chữ ký thông báo lỗi của từng hệ quản trị CSDL.
ERROR_SIGNATURES: dict[str, list[re.Pattern]] = {
    dbms: [re.compile(p, re.IGNORECASE) for p in patterns]
    for dbms, patterns in {
        "MySQL/MariaDB": [
            r"You have an error in your SQL syntax",
            r"check the manual that (?:corresponds to|fits) your (?:MySQL|MariaDB) server version",
            r"Warning.{0,60}\bmysqli?_",
            r"supplied argument is not a valid MySQL",
            r"com\.mysql\.jdbc",
            r"MySqlException",
        ],
        "PostgreSQL": [
            r"PostgreSQL.{0,30}ERROR",
            r"unterminated quoted string at or near",
            r"syntax error at or near",
            r"org\.postgresql\.util\.PSQLException",
            r"\bpg_query\(\)",
        ],
        "SQLite": [
            r"sqlite3\.OperationalError",
            r"SQLITE_ERROR",
            r"SQLite/JDBCDriver",
            r"SQLiteException",
            r"unrecognized token: \"",
            r"near \"[^\"]{0,40}\": syntax error",
            r"Warning.{0,40}sqlite_",
        ],
        "Microsoft SQL Server": [
            r"Unclosed quotation mark after the character string",
            r"Microsoft OLE DB Provider for SQL Server",
            r"\[SQL Server\]",
            r"System\.Data\.SqlClient\.SqlException",
            r"ODBC SQL Server Driver",
            r"Incorrect syntax near",
        ],
        "Oracle": [
            r"\bORA-\d{5}",
            r"quoted string not properly terminated",
            r"oracle\.jdbc",
            r"\bPLS-\d{5}",
        ],
    }.items()
}

ERROR_PAYLOADS = ["'", '"', "')", "\\"]

# (nhãn, đúng 1, sai 1, đúng 2, sai 2) với {v} là giá trị gốc của tham số.
BOOLEAN_PAIRS = [
    ("số", "{v} AND 1=1", "{v} AND 1=2", "{v} AND 5=5", "{v} AND 5=6"),
    ("chuỗi nháy đơn", "{v}' AND '1'='1", "{v}' AND '1'='2", "{v}' AND '5'='5", "{v}' AND '5'='6"),
    ("chuỗi nháy kép", '{v}" AND "1"="1', '{v}" AND "1"="2', '{v}" AND "5"="5', '{v}" AND "5"="6'),
]

SIM_SAME = 0.97  # hai phản hồi coi là "giống nhau" khi tỉ lệ >= ngưỡng này
SIM_DIFF = 0.95  # coi là "khác nhau" khi tỉ lệ < ngưỡng này
MAX_COMPARE = 20000

RECOMMENDATION = (
    "Dùng câu lệnh tham số hóa (prepared statement / parameterized query) hoặc ORM thay vì nối chuỗi "
    "vào câu SQL; kiểm tra kiểu và độ dài dữ liệu đầu vào; cấp cho tài khoản CSDL quyền tối thiểu; "
    "không hiển thị thông báo lỗi CSDL cho người dùng."
)


def match_db_error(body: str) -> tuple[str, str] | None:
    """Trả về (tên DBMS, đoạn trích) nếu `body` chứa thông báo lỗi CSDL."""
    for dbms, patterns in ERROR_SIGNATURES.items():
        for pat in patterns:
            m = pat.search(body)
            if m:
                start, end = max(0, m.start() - 20), min(len(body), m.end() + 60)
                return dbms, " ".join(body[start:end].split())
    return None


def similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    a, b = a[:MAX_COMPARE], b[:MAX_COMPARE]
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


_HIDDEN_VALUE_RE = re.compile(
    r"""(<input[^>]*type\s*=\s*['"]hidden['"][^>]*value\s*=\s*['"])[^'"]*(['"])""", re.IGNORECASE
)


def _normalize(body: str) -> str:
    """Bỏ giá trị ô ẩn (token CSRF đổi mỗi lần tải) để so sánh chính xác hai phản hồi."""
    return _HIDDEN_VALUE_RE.sub(r"\1\2", body)


def _clean(body: str, payload: str) -> str:
    """Bỏ phần payload bị trang phản chiếu lại để không so sánh nhầm vào chính payload."""
    if not payload:
        return body
    for variant in {payload, html.escape(payload), html.escape(payload, quote=False), quote(payload), quote_plus(payload)}:
        body = body.replace(variant, "")
    return body


class SqlInjectionCheck(ActiveCheck):
    """Phát hiện SQL Injection (dựa trên lỗi CSDL và so sánh đúng/sai)."""

    name = "sqli"

    def __init__(self, max_requests: int = 400, max_points: int = 40) -> None:
        super().__init__(max_requests)
        self.max_points = max_points

    def run(self, target: str, pages: list[Page]) -> list[Finding]:
        findings: list[Finding] = []
        for point in build_points(pages, target, self.max_points, self.exclude):
            if self.exhausted:
                break
            finding = self._test_point(point)
            if finding:
                findings.append(finding)
        return findings

    # ---------- gửi request ----------
    def _fetch(self, point: InjectionPoint, value: str) -> str | None:
        data = point.with_value(value)
        if point.method == "POST":
            resp = self.send("POST", point.url, data=data)
        else:
            resp = self.send("GET", point.url, params=data)
        if resp is None:
            return None
        return resp.text

    def _test_point(self, point: InjectionPoint) -> Finding | None:
        v = point.original or "1"
        base1 = self._fetch(point, v)
        if base1 is None:
            return None
        # 1) dựa trên lỗi: payload gây lỗi cú pháp, đối chiếu chữ ký DBMS (baseline không được có lỗi)
        if match_db_error(base1) is None:
            for payload in ERROR_PAYLOADS:
                body = self._fetch(point, v + payload)
                if body is None:
                    continue
                hit = match_db_error(body)
                if hit:
                    dbms, snippet = hit
                    return self._finding(
                        point,
                        f"Phát hiện SQL Injection dựa trên lỗi ({dbms}): chèn ký tự {payload!r} vào "
                        f"tham số làm CSDL trả về thông báo lỗi cú pháp.",
                        f"{point.method} | Payload: {v + payload!r} | Lỗi {dbms}: {snippet}",
                    )
        # 2) dựa trên so sánh đúng/sai
        found = self._boolean(point, v, base1)
        if found is None and v == DEFAULT_TEXT:
            # Giá trị điền sẵn "test" thường không có trong CSDL nên điều kiện đúng/sai cùng cho trang
            # "không tìm thấy" (không phân biệt được). Thử lại với giá trị gốc "1" (id hợp lệ thường gặp).
            base_one = self._fetch(point, "1")
            if base_one is not None:
                found = self._boolean(point, "1", base_one)
        return found

    def _boolean(self, point: InjectionPoint, v: str, base1: str) -> Finding | None:
        base2 = self._fetch(point, v)
        if base2 is None:
            return None
        nb1 = _normalize(base1)
        exact = nb1 == _normalize(base2)  # trang ổn định tuyệt đối (sau khi bỏ token ẩn)
        if not exact and similarity(base1, base2) < 0.99:
            return None  # trang tự thay đổi giữa hai lần gọi: không so sánh được, tránh dương tính giả

        def judge(t_payload: str, f_payload: str) -> tuple[float, float] | None:
            t = self._fetch(point, t_payload)
            f = self._fetch(point, f_payload)
            if t is None or f is None:
                return None
            t, f = _clean(t, t_payload), _clean(f, f_payload)
            s_bt, s_tf = similarity(base1, t), similarity(t, f)
            if s_bt >= SIM_SAME and s_tf < SIM_DIFF:
                return s_bt, s_tf
            # Trang lớn mà chỉ vài chữ khác nhau (ví dụ "exists"/"MISSING") làm tỉ lệ giống nhau vẫn cao;
            # khi trang ổn định tuyệt đối thì so sánh chính xác: đúng == gốc, sai khác đúng.
            nt, nf = _normalize(t), _normalize(f)
            if exact and nt == nb1 and nf != nt:
                return similarity(nb1, nt), similarity(nt, nf)
            return None

        for label, t1, f1, t2, f2 in BOOLEAN_PAIRS:
            if self.exhausted:
                return None
            first = judge(t1.format(v=v), f1.format(v=v))
            if not first:
                continue
            second = judge(t2.format(v=v), f2.format(v=v))  # xác nhận bằng cặp thứ hai
            if second:
                s_bt, s_tf = second
                return self._finding(
                    point,
                    f"Phát hiện SQL Injection dựa trên so sánh đúng/sai (ngữ cảnh {label}): điều kiện "
                    f"đúng cho trang giống bình thường, điều kiện sai cho trang khác hẳn, lặp lại với hai cặp payload.",
                    f"{point.method} | Cặp payload: {t1.format(v=v)!r} (đúng) / {f1.format(v=v)!r} (sai) | "
                    f"độ giống đúng-gốc = {s_bt:.2f}, đúng-sai = {s_tf:.2f}",
                )
        return None

    def _finding(self, point: InjectionPoint, description: str, evidence: str) -> Finding:
        return Finding(
            type=SQLI,
            url=point.url,
            param=point.param,
            severity=Severity.HIGH,
            evidence=evidence,
            description=description,
            recommendation=RECOMMENDATION,
        )
