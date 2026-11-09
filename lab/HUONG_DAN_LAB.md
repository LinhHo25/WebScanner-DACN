# Hướng dẫn dựng lab thử nghiệm

> **Trạng thái: CHƯA KIỂM CHỨNG.** Máy dùng để viết file này chưa cài Docker nên
> `docker-compose.yml` và các bước dưới đây chưa được chạy thử. Khi dựng lần đầu,
> nếu bước nào khác với mô tả, hãy sửa lại file này cho đúng thực tế.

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

## 3. Cài đặt DVWA lần đầu
1. Mở http://localhost:8081/setup.php, bấm **Create / Reset Database**.
2. Trang đăng nhập hiện ra. Đăng nhập: `admin` / `password`.
3. Vào **DVWA Security** (http://localhost:8081/security.php), chọn **Low** rồi **Submit**.
   Mức Low giúp các lỗi SQL Injection, XSS dễ phát hiện để kiểm thử.

## 4. Chạy công cụ quét
Cài thư viện một lần: `pip install -r requirements.txt` (chạy ở thư mục `WebScanner`).

**Juice Shop (không cần đăng nhập):**
```powershell
python -X utf8 -m scanner http://localhost:3000/ --max-depth 2 --max-pages 30
```
Juice Shop là SPA nên crawler HTML chỉ thấy ít trang và form; đây là hạn chế đã biết,
sẽ được ghi nhận trong phần thực nghiệm.

**DVWA (cần phiên đăng nhập):** crawler chưa tự đăng nhập, nên lấy cookie từ trình duyệt:
1. Đăng nhập DVWA trên trình duyệt, mở DevTools -> Application/Storage -> Cookies.
2. Chép giá trị `PHPSESSID` (và `security=low`).
```powershell
python -X utf8 -m scanner http://localhost:8081/ --cookie "PHPSESSID=<giá trị>; security=low" --delay 0.2
```
Crawler bỏ qua link `logout.php` để không làm mất phiên. Nếu quét ra trang đăng nhập thay vì
trang chủ DVWA nghĩa là cookie sai hoặc hết hạn.

## 5. Xử lý sự cố
- Cổng bận: đổi số cổng bên trái trong `docker-compose.yml` (ví dụ `127.0.0.1:8082:80`).
- Xem log: `docker compose logs dvwa`.
- Đặt lại DVWA về trạng thái ban đầu: `docker compose down` rồi `up -d`, sau đó làm lại bước 3.
