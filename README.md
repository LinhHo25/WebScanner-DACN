# WebScanner-DACN

Chương trình dò quét lỗ hổng website — đồ án chuyên ngành *"Xây dựng và thử nghiệm chương trình
dò quét lỗ hổng của Website"* (HUTECH, ngành An ninh mạng, lớp 23DTHE4).

Nhóm thực hiện: Trương Nhật Đăng (2380600497), Hồ Ngọc Linh (2380601216).
GVHD: ThS. Đặng Văn Thành Nhân.

## ⚠ Phạm vi sử dụng (bắt buộc)

**Chỉ quét `localhost`, địa chỉ IP nội bộ hoặc lab tự dựng** (DVWA, OWASP Juice Shop trong thư mục `lab/`).
Quét website của người khác khi chưa được phép là vi phạm pháp luật. Chương trình từ chối
mục tiêu có địa chỉ công cộng (xem `scanner/scope.py`), nhưng trách nhiệm vẫn thuộc người dùng.

## Trạng thái (cuối tuần 4 -> đầu tuần 5)

| Thành phần | Trạng thái |
|---|---|
| Mô hình `Finding`, `Page`, `Form` | xong |
| `HttpClient` (timeout, User-Agent, giới hạn tốc độ) | xong |
| Crawler BFS cùng origin, lấy link + form | xong |
| Khung plugin `BaseCheck`, `Engine`, điểm cắm xử lý sau (cho AI nếu quyết định làm) | xong |
| Plugin header bảo mật + cờ cookie | xong |
| CLI | **bản xem trước** (`python -m scanner <url>`), CLI đầy đủ làm ở tuần 5 |
| SQL Injection, XSS, lộ file/thư mục | chưa làm (tuần 6) |
| Web UI Flask, xuất báo cáo | chưa làm (tuần 7) |
| Lưu CSDL SQLite | mới có lược đồ `db/schema.sql`, chưa có mã ghi dữ liệu |
| Lab Docker | có file cấu hình, **chưa kiểm chứng** (chưa cài Docker) |

## Cài đặt và chạy

Yêu cầu Python 3.12.

```powershell
cd WebScanner
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Chạy thử trên máy chủ cục bộ
python -X utf8 -m scanner http://localhost:8081/ --max-depth 2 --max-pages 50
```

Tùy chọn: `--delay <giây>` (nghỉ giữa các request), `--timeout`, `--cookie "PHPSESSID=...; security=low"`,
`-v` (log từng request). Chi tiết dựng lab: [`lab/HUONG_DAN_LAB.md`](lab/HUONG_DAN_LAB.md).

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
  __main__.py      CLI bản xem trước
db/schema.sql      SQLite: scans, pages, forms, findings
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
