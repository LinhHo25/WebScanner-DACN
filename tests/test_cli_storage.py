"""Kiểm thử CLI đầy đủ (tuần 5) và lớp lưu trữ SQLite."""

import json

import pytest

from scanner.checks import AVAILABLE_CHECKS, checks_by_name
from scanner.cli import main
from scanner.engine import Engine
from scanner.http_client import HttpClient
from scanner.storage import ScanStore


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "scan.db")


def test_store_roundtrip(lab_server, db):
    result = Engine(HttpClient(timeout=3), max_depth=1).scan(lab_server + "/")
    with ScanStore(db) as store:
        scan_id = store.save(result, max_depth=1, max_pages=50)
        scans = store.list_scans()
        saved = store.get_scan(scan_id)
    assert scans[0]["id"] == scan_id
    assert scans[0]["page_count"] == len(result.pages)
    assert scans[0]["finding_count"] == len(result.findings)
    assert saved["status"] == "done" and saved["max_depth"] == 1
    assert {p["url"] for p in saved["pages"]} == {p.url for p in result.pages}
    assert sum(len(p["forms"]) for p in saved["pages"]) == sum(len(p.forms) for p in result.pages)
    assert [f["type"] for f in saved["findings"]] == [f.type for f in result.findings]
    # phát hiện được gắn đúng trang
    assert all(f["page_id"] is not None for f in saved["findings"])


def test_store_failed_scan_and_missing_id(db):
    result = Engine(HttpClient(timeout=1)).scan("http://127.0.0.1:1/")
    with ScanStore(db) as store:
        scan_id = store.save(result, 2, 50)
        assert store.get_scan(scan_id)["status"] == "failed"
        assert store.get_scan(9999) is None


def test_cli_scan_saves_and_history_show(lab_server, db, capsys):
    assert main(["scan", lab_server + "/", "--max-depth", "1", "--timeout", "3", "--db", db]) == 0
    err = capsys.readouterr().err
    assert "Đã lưu lần quét #1" in err

    assert main(["history", "--db", db]) == 0
    out = capsys.readouterr().out
    assert lab_server in out and "done" in out

    assert main(["show", "1", "--db", db]) == 0
    out = capsys.readouterr().out
    assert "Lần quét #1" in out and "missing-security-header" in out
    assert "Tổng hợp theo mức độ" in out

    assert main(["show", "1", "--db", db, "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["id"] == 1 and data["findings"]


def test_cli_show_unknown_id(db, capsys):
    ScanStore(db).close()
    assert main(["show", "42", "--db", db]) == 1
    assert "Không có lần quét #42" in capsys.readouterr().err


def test_cli_history_without_db(tmp_path, capsys):
    assert main(["history", "--db", str(tmp_path / "none.db")]) == 0
    assert "Chưa có CSDL" in capsys.readouterr().out


def test_cli_json_output_to_file(lab_server, tmp_path, capsys):
    out_file = tmp_path / "kq.json"
    rc = main(["scan", lab_server + "/", "--max-depth", "1", "--timeout", "3",
               "--format", "json", "-o", str(out_file), "--no-save"])
    assert rc == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["target"] == lab_server + "/"
    assert len(data["pages"]) == 4
    assert {f["type"] for f in data["findings"]} == {"missing-security-header", "insecure-cookie"}
    assert all(f["severity"] in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"} for f in data["findings"])


def test_cli_select_checks(lab_server, capsys):
    assert main(["scan", lab_server + "/", "--max-depth", "0", "--timeout", "3",
                 "--checks", "headers", "--no-save"]) == 0
    assert main(["scan", lab_server + "/", "--checks", "khongco", "--no-save"]) == 2
    assert "Plugin không tồn tại" in capsys.readouterr().err


def test_cli_checks_lists_plugins(capsys):
    assert main(["checks"]) == 0
    assert "headers" in capsys.readouterr().out


def test_checks_by_name():
    assert [c.name for c in checks_by_name(["headers"])] == ["headers"]
    assert "headers" in AVAILABLE_CHECKS
    with pytest.raises(ValueError):
        checks_by_name(["khong_ton_tai"])


def test_cli_shortcut_url_without_subcommand(lab_server, capsys):
    assert main([lab_server + "/", "--max-depth", "0", "--timeout", "3", "--no-save"]) == 0
    assert "== Trang đã crawl (1) ==" in capsys.readouterr().out
