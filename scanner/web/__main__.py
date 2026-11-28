"""Chạy Web UI: python -m scanner.web [--port 5000] [--db scanner.db]

Máy chủ CHỈ lắng nghe 127.0.0.1 (không có tùy chọn đổi địa chỉ lắng nghe).
"""

from __future__ import annotations

import argparse

from .app import DEFAULT_DB, create_app

HOST = "127.0.0.1"


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m scanner.web", description="Web UI của WebScanner-DACN (chỉ 127.0.0.1)")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--db", default=DEFAULT_DB, help=f"file SQLite dùng chung với CLI (mặc định {DEFAULT_DB})")
    args = p.parse_args()
    app = create_app(db_path=args.db)
    print(f"WebScanner Web UI: http://{HOST}:{args.port}/  (CSDL: {args.db}). Nhấn Ctrl+C để dừng.")
    app.run(host=HOST, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
