# Hướng dẫn dựng lab thử nghiệm

> **Trạng thái: ĐÃ KIỂM CHỨNG** ngày 28/11/2026 trên Windows 11 + Docker Desktop 29.x: hai container chạy,
> `lab/setup_dvwa.py` và các lệnh quét dưới đây đã được chạy thật. Kết quả chi tiết (kèm phiên bản image):
> `docs/ket_qua_lab/README.md`.

**Quy tắc bắt buộc:** chỉ quét hai ứng dụng trong lab này (hoặc máy tự dựng khác).
Không quét bất kỳ website nào không thuộc nhóm. Công cụ sẽ từ chối mục tiêu không phải
`localhost` / IP nội bộ.

## 1. Cài Docker Desktop
1. Tải Docker Desktop cho Windows từ trang chủ Docker, cài đặt và khởi động lại nếu được yêu cầu.
2. Docker Desktop cần WSL 2 (trình cài đặt sẽ hướng dẫn bật). Có thể cần bật ảo hóa trong BIOS.
3. Mở PowerShell, kiểm tra: `docker --version` và `docker compose version`.

## 2. Khởi động lab
```powershell
cd E:\DoAnCN\WebScanner\lab
docker compose up -d
docker compose ps
```
Lần đầu Docker sẽ tải hai image nên cần chờ. Sau đó:

| Ứng dụng | Địa chỉ | Ghi chú |
|---|---|---|
| DVWA | http://localhost:8081/ | PHP/MySQL, có nhiều mức độ bảo mật |
| OWASP Juice Shop | http://localhost:3000/ | Ứng dụng web đơn trang (SPA) |

Dừng lab: `docker compose down`.

## 3. Cài đặt DVWA bằng một lệnh
```powershell
python -X utf8 lab/setup_dvwa.py
```
Script (dùng `requests`, chỉ chạy với localhost/IP nội bộ) làm đúng các bước thao tác tay: lấy `user_token` ở
`/setup.php` rồi bấm **Create / Reset Database**, đăng nhập `admin` / `password`, đặt **DVWA Security = low** ở
`/security.php`, rồi in cookie dạng `PHPSESSID=...; security=low` để truyền cho `--cookie`.
- Tùy chọn: `--url http://127.0.0.1:8081` (mặc định), `--level low|medium|high|impossible`, `--quiet` (chỉ in cookie).
- Chạy lại được nhiều lần: mỗi lần tạo lại CSDL và cấp phiên mới, nên guestbook bị XSS lưu trữ làm bẩn sau mỗi lần quét
  cũng được dọn sạch. Nên chạy lại script trước mỗi lần quét DVWA mới.
- Thủ công (nếu cần): mở `http://localhost:8081/setup.php` -> **Create / Reset Database** -> đăng nhập -> **DVWA Security** -> Low.

## 4. Chạy công cụ quét
Cài thư viện một lần: `pip install -r requirements.txt` (chạy ở thư mục `WebScanner`).

**DVWA (cần phiên đăng nhập):**
```powershell
$c = python -X utf8 lab/setup_dvwa.py --quiet
python -X utf8 -m scanner scan http://127.0.0.1:8081/ --cookie $c --max-depth 3 --max-pages 80 --delay 0.05 `
  --exclude "setup\.php|security\.php|logout" --report docs/ket_qua_lab/dvwa_bao_cao.html
```
- **`--exclude <regex>` là bắt buộc trong thực tế với DVWA**: không có nó, plugin sẽ
  gửi payload vào form của `setup.php` (đặt lại CSDL) và `security.php` (đổi mức bảo mật), còn crawler có thể mở
  `logout.php` (mất phiên), khiến phần quét sau đó chạy trên phiên/mức bảo mật sai. Có thể dùng `--exclude` nhiều lần; trong Web UI nhập vào ô
  **Loại trừ URL** (mỗi dòng một regex). Regex tìm trong `đường dẫn + query`, không phân biệt hoa/thường.
- Đã kiểm chứng: với `--exclude` trên, phiên giữ nguyên đăng nhập suốt lần quét (không có trang `login.php` nào bị crawl,
  `security=low` không đổi).
- Lệnh `exec/` (command injection) của DVWA làm request `ping` chậm, có thể gặp một dòng "ReadTimeout" khi quét; vô hại.

**Juice Shop (không cần đăng nhập):**
```powershell
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --max-depth 3 --max-pages 50
```
Juice Shop là SPA (Angular): HTML trả về chỉ có khung và script, không có link/form để crawler HTML theo, nên chỉ crawl được
trang gốc. Thấy được `robots.txt`, thư mục `/ftp/` (listing), thiếu header CSP/Referrer-Policy.
Muốn kiểm tra API phía sau SPA thì cung cấp thủ công địa chỉ endpoint (cùng origin) bằng `--seed-url` (lặp lại được):
```powershell
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --seed-url "http://127.0.0.1:3000/rest/products/search?q=test"
```
Đây là URL do người dùng chỉ định, KHÔNG phải do crawler tự phát hiện; báo cáo cần ghi rõ điều đó.

Xem kết quả thật và bảng so sánh với lỗ hổng mong đợi tại `docs/ket_qua_lab/README.md`.

## 5. Xử lý sự cố
- Cổng bận: đổi số cổng bên trái trong `docker-compose.yml` (ví dụ `127.0.0.1:8082:80`).
- Xem log: `docker compose logs dvwa`.
- Đặt lại DVWA: chạy lại `python lab/setup_dvwa.py` (đủ để dọn guestbook và tạo phiên mới), hoặc
  `docker compose restart dvwa` rồi chạy lại script.
- Quét ra trang `login.php` giữa chừng: cookie hết hạn/sai, hoặc quên `--exclude` nên đã đụng `security.php`/`setup.php`/`logout`.
- `setup_dvwa.py` báo không thấy `user_token`: DVWA còn đang khởi động, chờ vài giây rồi chạy lại.
