# WebScanner-DACN

Chương trình dò quét lỗ hổng website — đồ án chuyên ngành *"Xây dựng và thử nghiệm chương trình
dò quét lỗ hổng của Website"* (HUTECH, ngành An ninh mạng, lớp 23DTHE4).

Nhóm thực hiện: Trương Nhật Đăng (2380600497), Hồ Ngọc Linh (2380601216).
GVHD: ThS. Đặng Văn Thành Nhân.

## ⚠ Phạm vi sử dụng (bắt buộc)

**Chỉ quét `localhost`, địa chỉ IP nội bộ hoặc lab tự dựng** (DVWA, OWASP Juice Shop trong thư mục `lab/`).
Quét website của người khác khi chưa được phép là vi phạm pháp luật. Chương trình từ chối
mục tiêu có địa chỉ công cộng (xem `scanner/scope.py`), nhưng trách nhiệm vẫn thuộc người dùng.

## Trạng thái (cuối tuần 8)

| Thành phần | Trạng thái |
|---|---|
| Mô hình `Finding`, `Page`, `Form` | xong |
| `HttpClient` (timeout, User-Agent, giới hạn tốc độ) | xong |
| Crawler BFS cùng origin, lấy link + form | xong |
| Khung plugin `BaseCheck`, `Engine`, điểm cắm xử lý sau (cho AI nếu quyết định làm) | xong |
| Plugin header bảo mật + cờ cookie | xong |
| CLI đầy đủ (`scan`, `history`, `show`, `checks`, xuất JSON) | xong |
| Lưu CSDL SQLite (`ScanStore`, `db/schema.sql`) | xong |
| Khung plugin chủ động (`ActiveCheck`, `HttpClient.request/post`, hạn mức `--max-requests`, dựng điểm chèn) | xong |
| Plugin `sqli` (lỗi CSDL + so sánh đúng/sai) - Đăng | xong |
| Plugin `xss` (phản chiếu + lưu trữ) - Đăng | xong |
| Plugin `exposed_files` (file nhạy cảm, directory listing, robots.txt) - Linh | xong |
| Mini lab cục bộ `lab/mini_lab.py` (thay Docker tạm thời) | xong |
| Callback tiến trình trong `Engine` (crawl, bắt đầu/kết thúc từng plugin) | xong |
| Xuất báo cáo HTML/PDF (`scanner/report.py`, lệnh `report`, tùy chọn `--report`) - Đăng | xong |
| Web UI Flask (quét mới, tiến trình, kết quả, lịch sử, tải báo cáo) - Linh | xong |
| Lab Docker (DVWA, Juice Shop) + `lab/setup_dvwa.py` | xong, đã chạy thật ngày 28/11/2026 |
| Tùy chọn `--exclude`, `--seed-url`; thử nghiệm thật trên DVWA/Juice Shop | xong, kết quả ở `docs/ket_qua_lab/README.md` |
| `--js-discovery` (tìm endpoint trong JavaScript của SPA) | xong, Juice Shop tự tìm ra SQLi ở `/rest/products/search?q=` |
| `exposed_files`: ưu tiên thư mục đã crawl, dò bản sao lưu tệp PHP (`.bak`, `~`), sửa bỏ sót `/external/` - Linh | xong, có test |
| Web UI: URL xuất phát, dò JS, nút "Áp dụng mẫu DVWA", tổng hợp theo loại - Linh | xong, có test |
| Kịch bản demo (`docs/HUONG_DAN_DEMO.md`), `scripts/kiem_tra_truoc_demo.py`, `docs/TIEN_DO_TUAN8.md` | xong |
| Khung thực nghiệm so sánh với OWASP ZAP (`experiments/`) | xong; có số liệu so sánh trên DVWA và Juice Shop (ZAP đã chạy trọn vẹn ngày 14/12/2026), xem `experiments/KET_QUA_THUC_NGHIEM.md` |

## Cài đặt và chạy

Yêu cầu Python 3.12.

```powershell
cd WebScanner
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Chạy thử trên máy chủ cục bộ
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --max-depth 2 --max-pages 50

# Lab Docker: DVWA cần đăng nhập, dùng cookie do lab/setup_dvwa.py in ra và --exclude để không phá phiên
cd lab; docker compose up -d; cd ..
$c = python -X utf8 lab/setup_dvwa.py --quiet
python -X utf8 -m scanner scan http://127.0.0.1:8081/ --cookie $c --exclude "setup\.php|security\.php|logout"
```
Tùy chọn: `--exclude <regex>` (lặp lại được; URL khớp không được crawl và không bị gửi payload, có cả ô trong Web UI) và
`--seed-url <url>` (URL xuất phát bổ sung do người dùng cung cấp, cùng origin, ví dụ endpoint API của SPA).

### Web UI

```powershell
python -X utf8 -m scanner.web            # hoặc: python -X utf8 run_web.py
# mở http://127.0.0.1:5000/   (tùy chọn: --port 5000 --db scanner.db)
```
Web UI chỉ lắng nghe `127.0.0.1`, dùng chung file SQLite với CLI (mặc định `scanner.db`).
Các trang: quét mới (`/`), tiến trình (`/jobs/<id>`), kết quả (`/scans/<id>`), lịch sử (`/scans`).
Trang kết quả có nút tải báo cáo HTML/PDF, bảng tổng hợp theo loại và bộ lọc theo mức độ/loại/từ khóa (bấm thẻ mức độ hoặc dòng loại để lọc).
Form quét có ô **URL xuất phát bổ sung** (mỗi dòng một URL, cũng phải là lab), ô chọn **Dò endpoint trong JavaScript (SPA)** (tương đương `--js-discovery`),
ô **Loại trừ URL** và nút **Áp dụng mẫu DVWA** (điền URL, regex loại trừ, độ sâu và số trang; cookie vẫn dán tay). Mục tiêu không phải localhost/IP nội bộ bị từ chối ngay ở form.
Mỗi lúc chỉ chạy một lần quét; cookie nhập ở form không được lưu vào CSDL.

### Xuất báo cáo

```powershell
python -X utf8 -m scanner report 1 -o bao_cao.pdf            # báo cáo của lần quét #1 (đuôi .html hoặc .pdf)
python -X utf8 -m scanner report 1 --format html -o bc.html
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --report bao_cao.pdf   # quét xong xuất luôn
```
PDF dùng font Arial (hoặc Tahoma/Times/DejaVu) có sẵn trong hệ thống để hiển thị tiếng Việt; nếu không có
font nào, PDF rơi về Helvetica và dấu có thể sai (đặt font TTF vào `scanner/fonts/`). Báo cáo bật autoescape
nên payload XSS trong evidence không bao giờ được thực thi.

Thử nhanh không cần Docker: `python -X utf8 lab/mini_lab.py`, rồi quét `http://127.0.0.1:8000/`
(xem [`lab/HUONG_DAN_MINI_LAB.md`](lab/HUONG_DAN_MINI_LAB.md)). Chi tiết dựng lab Docker: [`lab/HUONG_DAN_LAB.md`](lab/HUONG_DAN_LAB.md).

## Các lệnh CLI

| Lệnh | Chức năng |
|---|---|
| `python -m scanner scan <url>` | quét một mục tiêu, in kết quả và lưu vào SQLite |
| `python -m scanner history` | liệt kê các lần quét đã lưu (`--limit`, `--db`) |
| `python -m scanner show <id>` | xem lại chi tiết một lần quét (`--format text\|json`, `--db`) |
| `python -m scanner report <id> -o <file>` | xuất báo cáo HTML/PDF của lần quét đã lưu (`--format html\|pdf`, `--db`) |
| `python -m scanner checks` | liệt kê các plugin kiểm tra hiện có |
| `python -m scanner.web` | chạy Web UI tại 127.0.0.1:5000 |

Gõ tắt `python -m scanner <url>` tương đương `scan <url>`.

Tùy chọn của `scan`:

| Tùy chọn | Ý nghĩa |
|---|---|
| `--max-depth N` | độ sâu crawl tối đa (mặc định 2) |
| `--max-pages N` | số trang tối đa (mặc định 50) |
| `--delay <giây>` | nghỉ giữa hai request |
| `--timeout <giây>` | timeout mỗi request |
| `--max-requests N` | số request tối đa cho mỗi plugin chủ động (mặc định 400) |
| `--cookie "PHPSESSID=...; security=low"` | cookie phiên (để quét sau khi đăng nhập lab) |
| `--exclude REGEX` | bỏ qua URL khớp regex (lặp lại được), crawler không tải và plugin không gửi payload |
| `--seed-url URL` | URL xuất phát bổ sung cùng origin (lặp lại được) |
| `--js-discovery` | tìm endpoint trong file JavaScript cùng origin (ứng dụng SPA như Juice Shop), bỏ qua đường dẫn nguy hiểm |
| `--checks a,b` | chỉ chạy các plugin được liệt kê (xem `checks`) |
| `--format text\|json` | định dạng kết quả (mặc định `text`) |
| `-o, --output <file>` | ghi kết quả ra file thay vì màn hình |
| `--db <file>` | file SQLite lưu lịch sử (mặc định `scanner.db`) |
| `--no-save` | không lưu lần quét vào CSDL |
| `--report <file>` | xuất báo cáo `.html` hoặc `.pdf` sau khi quét |
| `-v, --verbose` | in log từng request |

Ví dụ:

```powershell
python -X utf8 -m scanner scan http://localhost:8081/ --format json -o ketqua.json
python -X utf8 -m scanner history
python -X utf8 -m scanner show 1
```

## Các plugin kiểm tra

| Plugin | Loại | Cách phát hiện | Mức |
|---|---|---|---|
| `headers` | thụ động | thiếu header bảo mật, cookie thiếu cờ | LOW-MEDIUM |
| `sqli` | chủ động | chèn `'`, `"`... đối chiếu chữ ký lỗi MySQL/PostgreSQL/SQLite/MSSQL/Oracle; so sánh trang `AND 1=1` với `AND 1=2` (difflib) và xác nhận bằng cặp thứ hai | HIGH |
| `xss` | chủ động | chèn marker duy nhất + thẻ giả, kiểm tra có phản chiếu không mã hóa (thân trang/thuộc tính); gửi form POST rồi tải lại trang để tìm XSS lưu trữ | MEDIUM (phản chiếu), HIGH (lưu trữ) |
| `exposed_files` | chủ động | dò đường dẫn nhạy cảm, đối chiếu chữ ký nội dung, so với baseline soft 404; tìm directory listing; phân tích robots.txt | HIGH/MEDIUM/INFO |

Plugin chủ động chỉ gửi payload không phá hủy, không gửi vào form/URL có `logout`, `delete`, `password`...,
và bị giới hạn số request (`--max-requests`).

### Hạn chế hiện tại

- Chưa có time-based SQLi (blind dựa trên thời gian), chưa có UNION/stacked.
- Chưa phát hiện DOM-based XSS (cần trình duyệt thật); XSS chỉ xét ngữ cảnh thân trang và thuộc tính.
- Đã thử trên DVWA (mức low) và Juice Shop (xem `docs/ket_qua_lab/README.md`): phát hiện đủ SQLi, SQLi mù, XSS phản chiếu/lưu trữ,
  phpinfo, directory listing, thiếu header; bỏ sót XSS DOM (listing `/external/` đã được sửa ở tuần 8). Juice Shop là SPA nên crawler HTML chỉ thấy trang gốc;
  lỗi API chỉ phát hiện được khi cung cấp thủ công `--seed-url`. So sánh với OWASP ZAP (ZAP chạy trọn vẹn ngày 14/12/2026): trên DVWA Low WebScanner đạt recall 68,2% và precision 100% (ground truth nhóm lập, nên thiên lệch); ZAP đạt recall 50,0% và precision 26,8% (86,7% nếu chỉ tính các lớp có trong ground truth), rộng hơn về lớp lỗ hổng nhưng Active Scan mất 105 phút so với khoảng 77 giây; xem `experiments/KET_QUA_THUC_NGHIEM.md`.
- Web UI chưa có đăng nhập/phân quyền (chỉ nghe 127.0.0.1, một người dùng); trạng thái tiến trình nằm trong bộ nhớ nên mất khi tắt máy chủ (kết quả đã lưu vẫn còn). PDF dựng bằng xhtml2pdf nên bố cục đơn giản hơn bản HTML.
- Crawler chưa đăng nhập tự động (dùng `--cookie`), chưa chạy JavaScript (`--js-discovery` chỉ tìm đường dẫn trong mã script). Với `--js-discovery`, mỗi endpoint API là một trang nên plugin `headers` vẫn sinh một cảnh báo thô cho mỗi trang; Web UI, báo cáo HTML/PDF và đầu ra CLI gộp các cảnh báo cùng origin, loại, tham số/header và mức độ thành một vấn đề (ví dụ 73 cảnh báo thành 5 vấn đề trên Juice Shop), bấm vào vấn đề mới xem danh sách URL (PDF in sẵn danh sách). Việc gộp chỉ ở tầng hiển thị (`scanner/grouping.py`); finding thô, CSDL và JSON giữ nguyên nên số liệu thực nghiệm không đổi.

## Chuẩn bị demo và thực nghiệm

```powershell
python -X utf8 scripts/kiem_tra_truoc_demo.py [--skip-tests]   # danh sách ✓/✗ trước buổi demo (xem docs/HUONG_DAN_DEMO.md)
python -X utf8 experiments/chay_thuc_nghiem.py --muc-tieu dvwa  # chạy WebScanner với cấu hình cố định, lưu JSON
python -X utf8 experiments/cham_diem.py --ket-qua experiments/ket_qua/scanner_dvwa.json   # TP/FP/FN, precision, recall
python -X utf8 experiments/zap/chay_zap.py --muc-tieu dvwa      # OWASP ZAP trong Docker (cần pull ảnh ~3,5 GB)
```
Phương pháp, ground truth, quy tắc khớp và lưu ý công bằng: [`experiments/KE_HOACH_THUC_NGHIEM.md`](experiments/KE_HOACH_THUC_NGHIEM.md).
Kết quả chính thức (tuần 9, 13/12/2026; ZAP chạy lại trọn vẹn ngày 14/12/2026): [`experiments/KET_QUA_THUC_NGHIEM.md`](experiments/KET_QUA_THUC_NGHIEM.md); kết quả ZAP một phần của tuần 9 (60% và 35%) được giữ ở `experiments/ket_qua/zap_mot_phan_tuan9/` chỉ để đối chiếu. Số liệu thô trong `experiments/ket_qua/`.

## Kiểm thử

```powershell
python -X utf8 -m pytest -q
```
Các test dùng máy chủ HTTP cục bộ (`127.0.0.1`, cổng ngẫu nhiên) và mini lab, không cần Docker hay Internet.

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
  checks/exposed_files.py  file nhạy cảm, directory listing, robots.txt   (Linh)
  checks/sqli.py   SQL Injection   (Đăng)
  checks/xss.py    XSS phản chiếu / lưu trữ   (Đăng)
  injection.py     dựng điểm chèn từ URL/form đã crawl (khử trùng lặp, bỏ form nguy hiểm)
  report.py        xuất báo cáo HTML/PDF (Jinja2 + xhtml2pdf)   (Đăng)
  templates/report.html  mẫu báo cáo (CSS nội tuyến)
  web/             Web UI Flask: app.py (route), jobs.py (quét nền), templates/, static/   (Linh)
  cli.py           CLI: scan / history / show / report / checks, xuất text/JSON
  storage.py       ScanStore: lưu và đọc lịch sử quét bằng SQLite
  __main__.py      điểm vào `python -m scanner`, gọi cli
db/schema.sql      SQLite: scans, pages, forms, findings (do ScanStore dùng)
lab/               docker-compose + hướng dẫn dựng lab; mini_lab.py (lab cục bộ có lỗ hổng cố ý)
docs/ket_qua_tuan6/  kết quả quét thử mini lab
docs/ket_qua_tuan7/  báo cáo mẫu HTML/PDF
docs/anh_giao_dien/  ảnh chụp Web UI và báo cáo
docs/HUONG_DAN_DEMO.md  kịch bản demo 10-15 phút cho GVHD
docs/TIEN_DO_TUAN8.md   đánh giá tiến độ tuần 8, việc còn lại
scripts/kiem_tra_truoc_demo.py  kiểm tra ✓/✗ trước demo
experiments/       khung thực nghiệm: chạy, ground truth DVWA, chấm điểm, ZAP (Docker)
docs/uml/          nguồn PlantUML và ảnh PNG
tests/             pytest
tools/             plantuml.jar (tải riêng, không đưa vào git)
```

## Thêm một plugin kiểm tra

Tạo lớp kế thừa `BaseCheck` trong `scanner/checks/`, đặt `name`, cài `run(target, pages)` trả về
`list[Finding]`, rồi thêm vào `AVAILABLE_CHECKS` ở `scanner/checks/__init__.py`. Plugin cần gửi request thì kế thừa
`ActiveCheck` và gọi `self.send(...)` (Engine tự `bind(client)` trước khi chạy, `send` tính hạn mức request).

## Vẽ lại sơ đồ UML

Xem [`docs/uml/render.ps1`](docs/uml/render.ps1) (cần Java; tải `plantuml.jar` về `tools/`).
