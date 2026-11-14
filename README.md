# WebScanner-DACN

Chương trình dò quét lỗ hổng website — đồ án chuyên ngành *"Xây dựng và thử nghiệm chương trình
dò quét lỗ hổng của Website"* (HUTECH, ngành An ninh mạng, lớp 23DTHE4).

Nhóm thực hiện: Trương Nhật Đăng (2380600497), Hồ Ngọc Linh (2380601216).
GVHD: ThS. Đặng Văn Thành Nhân.

## ⚠ Phạm vi sử dụng (bắt buộc)

**Chỉ quét `localhost`, địa chỉ IP nội bộ hoặc lab tự dựng** (DVWA, OWASP Juice Shop trong thư mục `lab/`).
Quét website của người khác khi chưa được phép là vi phạm pháp luật. Chương trình từ chối
mục tiêu có địa chỉ công cộng (xem `scanner/scope.py`), nhưng trách nhiệm vẫn thuộc người dùng.

## Trạng thái (cuối tuần 5)

| Thành phần | Trạng thái |
|---|---|
| Mô hình `Finding`, `Page`, `Form` | xong |
| `HttpClient` (timeout, User-Agent, giới hạn tốc độ) | xong |
| Crawler BFS cùng origin, lấy link + form | xong |
| Khung plugin `BaseCheck`, `Engine`, điểm cắm xử lý sau (cho AI nếu quyết định làm) | xong |
| Plugin header bảo mật + cờ cookie | xong |
| CLI đầy đủ (`scan`, `history`, `show`, `checks`, xuất JSON) | xong |
| Lưu CSDL SQLite (`ScanStore`, `db/schema.sql`) | xong |
| SQL Injection, XSS, lộ file/thư mục | chưa làm (tuần 6) |
| Web UI Flask, xuất báo cáo HTML/PDF | chưa làm (tuần 7) |
| Lab Docker | có file cấu hình, **chưa kiểm chứng** (chưa cài Docker) |

## Cài đặt và chạy

Yêu cầu Python 3.12.

```powershell
cd WebScanner
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Chạy thử trên máy chủ cục bộ
python -X utf8 -m scanner scan http://localhost:8081/ --max-depth 2 --max-pages 50
```

Chi tiết dựng lab: [`lab/HUONG_DAN_LAB.md`](lab/HUONG_DAN_LAB.md).

## Các lệnh CLI

| Lệnh | Chức năng |
|---|---|
| `python -m scanner scan <url>` | quét một mục tiêu, in kết quả và lưu vào SQLite |
| `python -m scanner history` | liệt kê các lần quét đã lưu (`--limit`, `--db`) |
| `python -m scanner show <id>` | xem lại chi tiết một lần quét (`--format text\|json`, `--db`) |
| `python -m scanner checks` | liệt kê các plugin kiểm tra hiện có |

Gõ tắt `python -m scanner <url>` tương đương `scan <url>`.

Tùy chọn của `scan`:

| Tùy chọn | Ý nghĩa |
|---|---|
| `--max-depth N` | độ sâu crawl tối đa (mặc định 2) |
| `--max-pages N` | số trang tối đa (mặc định 50) |
| `--delay <giây>` | nghỉ giữa hai request |
| `--timeout <giây>` | timeout mỗi request |
| `--cookie "PHPSESSID=...; security=low"` | cookie phiên (để quét sau khi đăng nhập lab) |
| `--checks a,b` | chỉ chạy các plugin được liệt kê (xem `checks`) |
| `--format text\|json` | định dạng kết quả (mặc định `text`) |
| `-o, --output <file>` | ghi kết quả ra file thay vì màn hình |
| `--db <file>` | file SQLite lưu lịch sử (mặc định `scanner.db`) |
| `--no-save` | không lưu lần quét vào CSDL |
| `-v, --verbose` | in log từng request |

Ví dụ:

```powershell
python -X utf8 -m scanner scan http://localhost:8081/ --format json -o ketqua.json
python -X utf8 -m scanner history
python -X utf8 -m scanner show 1
```

## Kiểm thử

```powershell
python -X utf8 -m pytest -q
```
Các test dùng máy chủ HTTP cục bộ (`127.0.0.1`, cổng ngẫu nhiên), không cần Docker hay Internet.

## Cấu trúc

```
scanner/
  models.py        Finding, Severity, Page, Form
  http_client.py   requests.Session + timeout + User-Agent + rate limit
  crawler.py       BFS cùng origin, lấy link/form (BeautifulSoup)
  scope.py         từ chối mục tiêu không phải lab
  engine.py        crawler -> plugin -> Finding (+ điểm cắm postprocessors)
  checks/base.py   BaseCheck (giao diện plugin)
  checks/headers.py  header bảo mật + cờ cookie   (Linh)
  cli.py           CLI: scan / history / show / checks, xuất text/JSON
  storage.py       ScanStore: lưu và đọc lịch sử quét bằng SQLite
  __main__.py      điểm vào `python -m scanner`, gọi cli
db/schema.sql      SQLite: scans, pages, forms, findings (do ScanStore dùng)
lab/               docker-compose + hướng dẫn dựng lab
docs/uml/          nguồn PlantUML và ảnh PNG
tests/             pytest
tools/             plantuml.jar (tải riêng, không đưa vào git)
```

## Thêm một plugin kiểm tra

Tạo lớp kế thừa `BaseCheck` trong `scanner/checks/`, đặt `name`, cài `run(target, pages)` trả về
`list[Finding]`, rồi thêm vào `default_checks()` ở `scanner/checks/__init__.py`.

## Vẽ lại sơ đồ UML

Xem [`docs/uml/render.ps1`](docs/uml/render.ps1) (cần Java; tải `plantuml.jar` về `tools/`).
