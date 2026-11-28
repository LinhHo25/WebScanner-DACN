"""Lưu và đọc lịch sử quét bằng SQLite (lược đồ ở db/schema.sql).

CLI và Web UI (tuần 7) dùng chung lớp ScanStore này.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .engine import ScanResult

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "db" / "schema.sql"


class ScanStore:
    def __init__(self, path: str | Path = "scanner.db") -> None:
        self.path = str(path)
        self.con = sqlite3.connect(self.path)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA foreign_keys = ON")
        self.con.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        self._migrate()

    def _migrate(self) -> None:
        """Thêm cột checks/config cho CSDL tạo từ các tuần trước."""
        cols = {r["name"] for r in self.con.execute("PRAGMA table_info(scans)")}
        with self.con:
            if "checks" not in cols:
                self.con.execute("ALTER TABLE scans ADD COLUMN checks TEXT NOT NULL DEFAULT ''")
            if "config" not in cols:
                self.con.execute("ALTER TABLE scans ADD COLUMN config TEXT NOT NULL DEFAULT '{}'")

    def close(self) -> None:
        self.con.close()

    def __enter__(self) -> "ScanStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- ghi ----
    def save(
        self,
        result: ScanResult,
        max_depth: int,
        max_pages: int,
        checks: list[str] | None = None,
        config: dict | None = None,
    ) -> int:
        """Lưu một lần quét (trang, form, phát hiện) và trả về id của lần quét.

        checks: tên các plugin đã chạy; config: tham số quét (delay, max_requests...), KHÔNG chứa cookie.
        """
        status = "done" if result.pages else "failed"
        with self.con:  # một transaction
            cur = self.con.execute(
                "INSERT INTO scans(target, started_at, finished_at, status, max_depth, max_pages,"
                " checks, config) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    result.target,
                    result.started_at.isoformat(timespec="seconds"),
                    result.finished_at.isoformat(timespec="seconds"),
                    status,
                    max_depth,
                    max_pages,
                    ",".join(checks or []),
                    json.dumps(config or {}, ensure_ascii=False),
                ),
            )
            scan_id = cur.lastrowid
            page_ids: dict[str, int] = {}
            for p in result.pages:
                cur = self.con.execute(
                    "INSERT OR IGNORE INTO pages(scan_id, url, status_code, depth, content_type)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (scan_id, p.url, p.status_code, p.depth, p.content_type),
                )
                if not cur.rowcount:  # URL trùng trong cùng lần quét
                    continue
                page_ids[p.url] = cur.lastrowid
                for f in p.forms:
                    inputs = json.dumps(
                        [{"name": i.name, "type": i.type, "value": i.value} for i in f.inputs],
                        ensure_ascii=False,
                    )
                    self.con.execute(
                        "INSERT INTO forms(page_id, action, method, inputs) VALUES (?, ?, ?, ?)",
                        (page_ids[p.url], f.action, f.method, inputs),
                    )
            for f in result.findings:
                self.con.execute(
                    "INSERT INTO findings(scan_id, page_id, type, url, param, severity,"
                    " evidence, description, recommendation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan_id,
                        page_ids.get(f.url),
                        f.type,
                        f.url,
                        f.param,
                        f.severity.value,
                        f.evidence,
                        f.description,
                        f.recommendation,
                    ),
                )
        return scan_id

    def delete_scan(self, scan_id: int) -> bool:
        """Xóa một lần quét cùng trang/form/phát hiện của nó; trả về False nếu không tồn tại."""
        with self.con:
            cur = self.con.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0

    # ---- đọc ----
    def list_scans(self, limit: int = 20) -> list[dict]:
        rows = self.con.execute(
            "SELECT s.*,"
            " (SELECT COUNT(*) FROM pages p WHERE p.scan_id = s.id) AS page_count,"
            " (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count"
            " FROM scans s ORDER BY s.id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict | None:
        row = self.con.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        scan = dict(row)
        try:
            scan["config"] = json.loads(scan.get("config") or "{}")
        except ValueError:
            scan["config"] = {}
        pages = [dict(r) for r in self.con.execute(
            "SELECT * FROM pages WHERE scan_id = ? ORDER BY id", (scan_id,))]
        for p in pages:
            p["forms"] = [
                {"action": r["action"], "method": r["method"], "inputs": json.loads(r["inputs"])}
                for r in self.con.execute("SELECT * FROM forms WHERE page_id = ? ORDER BY id", (p["id"],))
            ]
        scan["pages"] = pages
        scan["findings"] = [dict(r) for r in self.con.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,))]
        return scan
