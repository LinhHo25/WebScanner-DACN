# Kịch bản demo cho GVHD (10-15 phút)

Mọi thứ chạy trên máy cục bộ, chỉ gửi request tới `127.0.0.1`. Các lệnh dưới đây viết cho PowerShell, chạy tại thư mục `WebScanner`.
Số liệu "kết quả mong đợi" lấy từ các lần chạy thật ghi ở `docs/ket_qua_lab/README.md` (DVWA Low, 06/12/2026: 26 trang, 118 phát hiện).

## A. Checklist trước demo (làm 10 phút trước giờ, không làm trước mặt GVHD)

1. Mở Docker Desktop, chờ biểu tượng xanh; bật lab: `docker compose -f lab/docker-compose.yml up -d`.
2. Cài DVWA ở mức Low và lấy cookie (chạy lại mỗi lần để guestbook sạch):
   ```powershell
   $c = python -X utf8 lab/setup_dvwa.py --quiet
   $c        # kiểm tra có dạng: PHPSESSID=...; security=low
   ```
3. Chạy script kiểm tra (✓/✗, mã thoát khác 0 nếu mục bắt buộc hỏng; thêm `--skip-tests` nếu đã chạy pytest rồi):
   ```powershell
   python -X utf8 scripts/kiem_tra_truoc_demo.py
   ```
   Cần thấy: thư viện đủ, pytest xanh, DVWA truy cập được/đăng nhập được/mức Low, Juice Shop truy cập được.
4. Mở sẵn 3 cửa sổ terminal tại `WebScanner`:
   - Terminal 1: lệnh CLI. Terminal 2: `python -X utf8 -m scanner.web` (Web UI, kiểm tra `http://127.0.0.1:5000/` mở được). Terminal 3 dự phòng.
5. Xóa lịch sử cũ để bảng `history` gọn: `Remove-Item scanner.db -ErrorAction SilentlyContinue` (tùy chọn; làm TRƯỚC khi bật Web UI).
6. Mở sẵn các tab trình duyệt: `http://127.0.0.1:8081/` (DVWA, đã đăng nhập), `http://127.0.0.1:3000/` (Juice Shop), Web UI.
7. Chuẩn bị bản dự phòng nếu mạng/Docker lỗi: kết quả có sẵn trong `docs/ket_qua_lab/` (`dvwa_bao_cao.pdf`, `dvwa_ket_qua.txt`) và ảnh trong `docs/anh_giao_dien/`.

## 0. Mở đầu (1 phút)
- Đề tài, nhóm, phạm vi **chỉ quét lab**: chương trình từ chối mục tiêu công cộng. Chứng minh ngay:
  ```powershell
  python -X utf8 -m scanner scan http://example.com/     # bị từ chối, mã thoát 2
  ```
- Kiến trúc một câu: crawler -> 4 plugin (`headers`, `sqli`, `xss`, `exposed_files`) -> `Finding` -> SQLite -> CLI / Web UI / báo cáo HTML-PDF. Không có thành phần AI.

## 1. Quét DVWA bằng CLI (3 phút)
```powershell
python -X utf8 -m scanner scan http://127.0.0.1:8081/ --cookie $c `
  --exclude "setup\.php|security\.php|logout" --delay 0.05 --max-depth 3 --max-pages 80
```
(Chạy khoảng 75 giây; trong lúc chờ nói về `--exclude`: không loại trừ thì plugin sẽ gửi payload vào `setup.php` đặt lại CSDL và `security.php` đổi mức bảo mật.)

Chỉ ra trong kết quả:
- Danh sách trang và form đã crawl (26 trang, 13 form).
- Phát hiện HIGH: SQLi `sqli/?id=`, SQLi mù `sqli_blind/?id=`, SQLi `brute/?username=`, XSS lưu trữ `xss_s/`, `config/config.inc.php.bak` (mã nguồn cấu hình lộ).
- MEDIUM: XSS phản chiếu `xss_r/?name=`, `phpinfo.php`, directory listing `/config/`, `/docs/`, `/external/`, `/vulnerabilities/`; INFO: `robots.txt`.
- Dòng tổng hợp theo mức độ (HIGH 5, MEDIUM 60, LOW 52, INFO 1). Nói thẳng: phần lớn LOW/MEDIUM là cảnh báo thiếu header lặp lại theo từng trang.
- Dòng "Đã lưu lần quét #N": kết quả vào SQLite. Dòng `POST .../exec/ ... ReadTimeout` là bình thường (lệnh `ping` của DVWA chậm).

## 2. Lịch sử, xem lại, xuất báo cáo (2 phút)
```powershell
python -X utf8 -m scanner history
python -X utf8 -m scanner show 1
python -X utf8 -m scanner report 1 -o bao_cao_dvwa.html
python -X utf8 -m scanner report 1 -o bao_cao_dvwa.pdf
start bao_cao_dvwa.pdf
```
Chỉ ra: trang bìa (mục tiêu, thời gian, cấu hình, plugin), bảng theo mức độ và theo loại, chi tiết và khuyến nghị từng phát hiện, dấu tiếng Việt đúng trong PDF, payload XSS trong bằng chứng chỉ là chữ (đã escape).
Thay `1` bằng ID thật nếu `history` có nhiều lần quét.

## 3. Quét bằng Web UI (3 phút)
Mở `http://127.0.0.1:5000/`.
1. Thử nhập `http://example.com/` -> thông báo từ chối.
2. Bấm **Áp dụng mẫu DVWA** (điền URL, regex loại trừ, độ sâu 3, 80 trang); dán `$c` vào ô **Cookie phiên** (in ra bằng `$c` ở terminal rồi copy).
3. Bấm **Bắt đầu quét**: trang tiến trình hiện giai đoạn, thanh phần trăm, nhật ký.
4. Trang **Kết quả**: thẻ mức độ (bấm để lọc), bảng **Tổng hợp theo loại** (bấm dòng để lọc), mở một phát hiện xem bằng chứng và khuyến nghị.
5. Bấm **Tải báo cáo HTML / PDF**. Trang **Lịch sử** hiện cả lần quét từ CLI (dùng chung `scanner.db`); thử nút **Xóa**.

Quét xong nhớ chạy lại `setup_dvwa.py` (mục A.2) để guestbook sạch cho lần quét sau.

## 4. Juice Shop (SPA) với `--js-discovery` (2 phút)
```powershell
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --no-save                # chỉ thấy trang gốc, header, robots.txt, /ftp/
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --js-discovery --no-save  # tự tìm endpoint trong JavaScript
```
- Lần 1: ứng dụng SPA, HTML không có link nên chỉ crawl được 1 trang.
- Lần 2: crawler tải các file `<script src>` cùng origin, tìm chuỗi đường dẫn, bỏ đường dẫn nguy hiểm (reset, đổi mật khẩu, xóa...), GET tối đa 60 endpoint (khoảng 61 trang, 157 request, vài giây) và **tự tìm ra** `/rest/products/search?q=` rồi phát hiện SQLi (HIGH, lỗi SQLite) ở tham số `q`.
- Trong Web UI làm tương tự: tick **Dò endpoint trong JavaScript (SPA)**. Ô **URL xuất phát bổ sung** tương đương `--seed-url` (endpoint do người dùng chỉ định).

## 5. Phương án dự phòng: mini lab (nếu Docker/DVWA lỗi)
```powershell
python -X utf8 lab/mini_lab.py            # terminal khác; mở http://127.0.0.1:8000/
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --max-depth 2
```
Mini lab cố ý có SQLi (`/item?id=`, `/search`), XSS (`/xss`, `/guestbook` lưu trữ), `.env`, `.git/`, listing `/files/`, `robots.txt`, và các trang đối chứng an toàn (`/safe`, `/echo`) để chứng minh không báo sai.
Mọi bước ở mục 2 và 3 làm y hệt được trên `http://127.0.0.1:8000/`. Kết quả lưu sẵn: `docs/ket_qua_tuan6/`, báo cáo mẫu `docs/ket_qua_tuan7/bao_cao_mau.html`.

## 6. Kiểm thử và an toàn (1 phút)
```powershell
python -X utf8 -m pytest -q
```
- Các test chạy với máy chủ cục bộ, không cần Docker/Internet; có test chứng minh `<script>` trong bằng chứng bị escape và cookie không lưu vào CSDL.
- An toàn: chỉ lab (`scanner/scope.py`), Web UI chỉ nghe 127.0.0.1, CSRF và CSP chặt, payload không phá hủy, hạn mức request mỗi plugin, không gửi vào form/URL nguy hiểm (`logout`, `delete`, `password`...).

## 7. Hạn chế đã biết (nói trước, đừng để bị hỏi mới nói)
- **XSS dựa trên DOM** (DVWA `xss_d/`, Juice Shop `#/search`): công cụ không chạy JavaScript nên bỏ sót; đây là giới hạn thiết kế.
- **SQLi dựa trên thời gian** (time-based) và UNION chưa có; SQLi mù chỉ bằng so sánh đúng/sai.
- **Nhiễu header trên endpoint API**: với `--js-discovery`, mỗi endpoint API là một "trang" nên cảnh báo thiếu header lặp lại hàng chục lần (cùng một cấu hình, nhiều URL). Chưa gộp theo origin.
- Juice Shop: phần lớn lỗi nằm ở API cần đăng nhập/JavaScript; số endpoint tìm được bị giới hạn 60 và chưa kiểm tra thủ công toàn bộ.
- DVWA mức Medium: SQLi `brute/` không còn phát hiện (DVWA đã escape); chưa xác minh thêm.
- Không phát hiện command injection, CSRF, upload, file inclusion (ngoài phạm vi 4 plugin).
- Crawler không tự đăng nhập (dùng `--cookie`); Web UI chưa có đăng nhập/phân quyền (chỉ nghe 127.0.0.1).
- So sánh với OWASP ZAP: ZAP đã chạy trọn vẹn ngày 14/12/2026 (Active Scan 100% trên cả hai mục tiêu); xem `experiments/KET_QUA_THUC_NGHIEM.md` trước khi nói số liệu khi demo. Lưu ý Active Scan của ZAP đổi mật khẩu `admin` của DVWA qua `csrf/`; sau khi chạy ZAP phải chạy lại `lab/setup_dvwa.py`.

## 8. Xử lý sự cố nhanh
- Cổng bận: `python -X utf8 -m scanner.web --port 5001`.
- `docker ps` báo lỗi: Docker Desktop chưa khởi động xong, chờ biểu tượng xanh rồi chạy lại mục A.1.
- `docker ps` thấy `lab-dvwa` đang chạy nhưng `http://127.0.0.1:8081` không mở được (log có "apache2 ... already running"): Apache bị kẹt file pid sau khi khởi động lại Docker. `lab/docker-compose.yml` đã tự xóa file này; nếu container tạo từ bản cũ, chạy `docker compose -f lab/docker-compose.yml up -d --force-recreate dvwa` rồi chạy lại `setup_dvwa.py`.
- Quét DVWA ra trang `login.php` giữa chừng: cookie hết hạn hoặc quên `--exclude`; chạy lại `setup_dvwa.py`.
- `setup_dvwa.py` báo không thấy `user_token`: DVWA còn đang khởi động, chờ vài giây.
- Quét báo "Không tải được trang nào": mục tiêu chưa chạy hoặc sai cổng.
- PDF mất dấu: kiểm tra có `C:\Windows\Fonts\arial.ttf` hoặc đặt font TTF vào `scanner/fonts/`.
- Muốn thử DVWA mức Medium: `python -X utf8 lab/setup_dvwa.py --level medium --quiet`; xong nhớ đặt lại `--level low`.
