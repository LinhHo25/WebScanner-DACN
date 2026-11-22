"""Mini lab: ứng dụng web CỐ TÌNH CÓ LỖ HỔNG để thử WebScanner khi chưa có Docker.

CẢNH BÁO: ứng dụng này chứa lỗ hổng thật (SQL Injection, XSS...). Chỉ chạy trên máy cá nhân,
chỉ bind 127.0.0.1, KHÔNG đưa lên Internet, KHÔNG dùng làm mẫu code. Mọi "bí mật" ở đây là giả.

Chạy:  python lab/mini_lab.py [--port 8000] [--soft404]
Quét:  python -m scanner scan http://127.0.0.1:8000/

Chỉ dùng thư viện chuẩn (http.server, sqlite3 trong bộ nhớ).
"""

from __future__ import annotations

import argparse
import html
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

WARNING = """
##############################################################
#  CẢNH BÁO: MINI LAB CỐ TÌNH CÓ LỖ HỔNG - CHỈ DÙNG CỤC BỘ    #
#  Chỉ lắng nghe 127.0.0.1. Không mở ra mạng, không đưa lên   #
#  Internet. Dữ liệu và "bí mật" trong lab đều là giả.        #
##############################################################
"""

PAGE = """<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>{title}</title></head>
<body><h1>{title}</h1>
{body}
<hr><p><a href="/">Trang chủ</a></p></body></html>"""

HOME_BODY = """
<ul>
  <li><a href="/search?q=ao">Tìm sản phẩm (SQLi dựa trên lỗi)</a></li>
  <li><a href="/item?id=1">Chi tiết sản phẩm (SQLi boolean, ẩn lỗi)</a></li>
  <li><a href="/safe?id=1">Sản phẩm an toàn (tham số hóa)</a></li>
  <li><a href="/xss?q=hello">Tìm kiếm (XSS phản chiếu)</a></li>
  <li><a href="/echo?msg=hello">Echo an toàn (đã mã hóa HTML)</a></li>
  <li><a href="/guestbook">Sổ khách (XSS lưu trữ)</a></li>
  <li><a href="/files/">Thư mục file</a></li>
</ul>
<form action="/search" method="get"><input type="text" name="q" value="ao"><input type="submit" value="Tìm"></form>
"""


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)")
    db.executemany(
        "INSERT INTO products VALUES (?,?,?)",
        [(1, "ao thun", 120000), (2, "ao khoac", 350000), (3, "quan jean", 280000), (4, "non luoi trai", 90000)],
    )
    db.commit()
    return db


class LabApp:
    """Trạng thái dùng chung của lab: CSDL và sổ khách."""

    def __init__(self, soft404: bool = False) -> None:
        self.db = make_db()
        self.lock = threading.Lock()
        self.guestbook: list[tuple[str, str]] = [("Admin", "Chào mừng đến sổ khách")]
        self.soft404 = soft404  # True: đường dẫn lạ trả 200 (mô phỏng soft 404)


def make_handler(app: LabApp):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # im lặng
            pass

        # ---- tiện ích ----
        def send_html(self, body: str, code: int = 200, ctype: str = "text/html") -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()  # cố ý KHÔNG có header bảo mật
            self.wfile.write(data)

        def page(self, title: str, body: str, code: int = 200) -> None:
            self.send_html(PAGE.format(title=title, body=body), code)

        def not_found(self) -> None:
            if app.soft404:
                self.page("Không tìm thấy", "<p>Trang này không tồn tại hoặc đã được di chuyển.</p>", 200)
            else:
                self.send_html("Not found", 404, "text/plain")

        def query(self) -> dict[str, str]:
            return {k: v[0] for k, v in parse_qs(urlsplit(self.path).query, keep_blank_values=True).items()}

        # ---- định tuyến ----
        def do_GET(self):  # noqa: N802
            path = urlsplit(self.path).path
            q = self.query()
            route = {
                "/": self.home, "/search": lambda: self.search(q), "/item": lambda: self.item(q),
                "/safe": lambda: self.safe(q), "/xss": lambda: self.xss(q), "/echo": lambda: self.echo(q),
                "/guestbook": self.guestbook_page, "/files/": self.files, "/robots.txt": self.robots,
                "/.git/HEAD": self.git_head, "/.git/config": self.git_config, "/.env": self.dotenv,
            }.get(path)
            if route:
                route()
            else:
                self.not_found()

        def do_POST(self):  # noqa: N802
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", 0))
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
            if path == "/guestbook":
                with app.lock:
                    # LỖ HỔNG: lưu nguyên văn, sẽ xuất ra không mã hóa (XSS lưu trữ)
                    app.guestbook.append((form.get("name", "")[:200], form.get("message", "")[:500]))
                self.page("Đã ghi", '<p>Cảm ơn bạn.</p><p><a href="/guestbook">Xem sổ khách</a></p>')
            else:
                self.not_found()

        # ---- các trang ----
        def home(self):
            self.page("Mini Lab (có lỗ hổng cố ý)", HOME_BODY)

        def search(self, q):
            term = q.get("q", "")
            # LỖ HỔNG: nối chuỗi vào SQL, hiện lỗi CSDL cho người dùng
            sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%'"
            try:
                with app.lock:
                    rows = app.db.execute(sql).fetchall()
            except sqlite3.Error as exc:
                self.page("Tìm sản phẩm", f"<p>Lỗi CSDL: sqlite3.{type(exc).__name__}: {html.escape(str(exc))}</p>")
                return
            items = "".join(f"<li>{html.escape(r[1])} - {r[2]} đ</li>" for r in rows) or "<li>Không có kết quả</li>"
            self.page("Tìm sản phẩm", f'<form method="get"><input name="q" value="{html.escape(term)}"></form><ul>{items}</ul>')

        def item(self, q):
            pid = q.get("id", "1")
            # LỖ HỔNG: nối chuỗi vào SQL (số), nhưng ẩn thông báo lỗi -> chỉ phát hiện được bằng boolean
            try:
                with app.lock:
                    row = app.db.execute(f"SELECT name, price FROM products WHERE id={pid}").fetchone()
            except sqlite3.Error:
                self.page("Sản phẩm", "<p>Không tìm thấy sản phẩm.</p>")
                return
            if row:
                self.page("Sản phẩm", f"<p>Tên: {html.escape(row[0])}</p><p>Giá: {row[1]} đ</p><p>Còn hàng, giao trong 2 ngày.</p>")
            else:
                self.page("Sản phẩm", "<p>Không tìm thấy sản phẩm.</p>")

        def safe(self, q):
            # AN TOÀN (đối chứng): câu lệnh tham số hóa
            with app.lock:
                row = app.db.execute("SELECT name, price FROM products WHERE id=?", (q.get("id", "1"),)).fetchone()
            if row:
                self.page("Sản phẩm an toàn", f"<p>Tên: {html.escape(row[0])}</p><p>Giá: {row[1]} đ</p><p>Còn hàng, giao trong 2 ngày.</p>")
            else:
                self.page("Sản phẩm an toàn", "<p>Không tìm thấy sản phẩm.</p>")

        def xss(self, q):
            term = q.get("q", "")
            # LỖ HỔNG: phản chiếu không mã hóa, cả trong thân trang lẫn trong thuộc tính
            self.page("Tìm kiếm", f'<form method="get"><input name="q" value="{term}"></form><p>Kết quả cho: {term}</p>')

        def echo(self, q):
            msg = html.escape(q.get("msg", ""), quote=True)
            # AN TOÀN (đối chứng): mã hóa HTML
            self.page("Echo", f'<form method="get"><input name="msg" value="{msg}"></form><p>Bạn nhập: {msg}</p>')

        def guestbook_page(self):
            with app.lock:
                entries = list(app.guestbook)
            # LỖ HỔNG: xuất không mã hóa
            rows = "".join(f"<li><b>{n}</b>: {m}</li>" for n, m in entries)
            form = ('<form action="/guestbook" method="post">'
                    '<input type="text" name="name" value="">'
                    '<textarea name="message"></textarea><input type="submit" value="Gửi"></form>')
            self.page("Sổ khách", f"<ul>{rows}</ul>{form}")

        def files(self):
            self.send_html(
                '<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1>'
                '<ul><li>ghi-chu.txt</li><li>bao-cao-cu.pdf</li></ul></body></html>'
            )

        def robots(self):
            self.send_html("User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /private/\n", ctype="text/plain")

        def git_head(self):
            self.send_html("ref: refs/heads/main\n", ctype="text/plain")

        def git_config(self):
            self.send_html("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://example.invalid/lab.git\n", ctype="text/plain")

        def dotenv(self):
            self.send_html("APP_ENV=lab\nDB_PASSWORD=mat_khau_gia_cho_lab\nSECRET_KEY=khoa-bi-mat-gia\n", ctype="text/plain")

    return Handler


def create_server(port: int = 8000, soft404: bool = False) -> ThreadingHTTPServer:
    """Tạo server chỉ bind 127.0.0.1 (port=0: hệ điều hành chọn cổng trống)."""
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(LabApp(soft404)))


def main() -> None:
    ap = argparse.ArgumentParser(description="Mini lab có lỗ hổng cố ý (chỉ 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--soft404", action="store_true", help="đường dẫn không tồn tại trả HTTP 200")
    args = ap.parse_args()
    server = create_server(args.port, args.soft404)
    print(WARNING)
    print(f"Mini lab đang chạy tại http://127.0.0.1:{server.server_address[1]}/  (Ctrl+C để dừng)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
