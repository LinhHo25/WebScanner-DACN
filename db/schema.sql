-- Lược đồ SQLite lưu lịch sử quét (WebScanner-DACN).
-- Tạo CSDL:  sqlite3 scanner.db < db/schema.sql
-- Cần bật khóa ngoại cho mỗi kết nối:  PRAGMA foreign_keys = ON;

PRAGMA foreign_keys = ON;

-- Một lần quét
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT    NOT NULL,                 -- URL xuất phát
    started_at  TEXT    NOT NULL,                 -- ISO 8601
    finished_at TEXT,                             -- NULL khi đang quét
    status      TEXT    NOT NULL DEFAULT 'running'
                CHECK (status IN ('running', 'done', 'failed')),
    max_depth   INTEGER NOT NULL DEFAULT 2,
    max_pages   INTEGER NOT NULL DEFAULT 50,
    checks      TEXT    NOT NULL DEFAULT '',      -- tên các plugin đã chạy, cách nhau bởi dấu phẩy
    config      TEXT    NOT NULL DEFAULT '{}'     -- JSON: delay, max_requests, ... (không lưu cookie)
);

-- Các trang crawler đã tải trong một lần quét
CREATE TABLE IF NOT EXISTS pages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url          TEXT    NOT NULL,
    status_code  INTEGER NOT NULL,
    depth        INTEGER NOT NULL DEFAULT 0,
    content_type TEXT    NOT NULL DEFAULT '',
    UNIQUE (scan_id, url)
);

-- Các form tìm thấy trên một trang
CREATE TABLE IF NOT EXISTS forms (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id    INTEGER NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    action     TEXT    NOT NULL,                  -- URL tuyệt đối
    method     TEXT    NOT NULL CHECK (method IN ('GET', 'POST')),
    inputs     TEXT    NOT NULL DEFAULT '[]'      -- JSON: [{"name":..,"type":..,"value":..}]
);

-- Các lỗ hổng/cấu hình thiếu an toàn phát hiện được
CREATE TABLE IF NOT EXISTS findings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id        INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    page_id        INTEGER REFERENCES pages(id) ON DELETE SET NULL,
    type           TEXT    NOT NULL,              -- ví dụ missing-security-header
    url            TEXT    NOT NULL,
    param          TEXT    NOT NULL DEFAULT '',
    severity       TEXT    NOT NULL
                   CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    evidence       TEXT    NOT NULL DEFAULT '',
    description    TEXT    NOT NULL DEFAULT '',
    recommendation TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_pages_scan    ON pages(scan_id);
CREATE INDEX IF NOT EXISTS idx_forms_page    ON forms(page_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
