# Kịch bản demo (buổi đánh giá tuần 8)

Thời lượng gợi ý: 10-12 phút. Tất cả chạy trên máy cục bộ, chỉ gửi request tới `127.0.0.1`.
Chuẩn bị trước: `pip install -r requirements.txt`, mở 3 cửa sổ terminal tại thư mục `WebScanner`, xóa `scanner.db` cũ
nếu muốn lịch sử sạch.

## 0. Giới thiệu (1 phút)
- Đề tài, phạm vi **chỉ quét lab**, chương trình từ chối mục tiêu công cộng.
- Kiến trúc: crawler -> plugin (headers, sqli, xss, exposed_files) -> Finding -> SQLite -> CLI / Web / báo cáo.

## 1. Dựng mục tiêu: mini lab (terminal 1)
```powershell
python -X utf8 lab/mini_lab.py
```
Mở `http://127.0.0.1:8000/` trong trình duyệt. Chỉ ra: ứng dụng cố ý có lỗi (SQLi ở `/item?id=`, `/search`; XSS ở `/xss`,
`/echo`, `/guestbook`; file `.env`, `.git/` bị lộ; thư mục `/files/` bật listing).
Nói rõ: do máy chưa cài được Docker nên DVWA/Juice Shop sẽ thử khi cài xong.

## 2. Quét bằng CLI (terminal 2)
```powershell
python -X utf8 -m scanner checks
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --max-depth 2
python -X utf8 -m scanner scan http://example.com/        # chứng minh bị từ chối (mã thoát 2)
```
Chỉ ra: danh sách trang/form đã crawl, các phát hiện theo mức độ, dòng "Đã lưu lần quét #N".

## 3. Quét bằng Web UI (terminal 3)
```powershell
python -X utf8 -m scanner.web
```
Mở `http://127.0.0.1:5000/`.
1. Trang **Quét mới**: URL `http://127.0.0.1:8000/`, giữ mặc định, chọn đủ 4 plugin. Thử trước một URL công cộng
   (`http://example.com/`) để thấy thông báo từ chối.
2. Bấm **Bắt đầu quét**: trang **tiến trình** hiện giai đoạn, thanh phần trăm và nhật ký (crawl từng trang, bắt đầu/xong từng plugin).
   Muốn thanh chạy chậm để dễ quan sát, đặt "Trễ giữa request" = 0.2.
3. Sang trang **Kết quả**: thẻ tổng hợp theo mức độ, lọc theo mức/loại/từ khóa, mở một phát hiện để xem bằng chứng và khuyến nghị,
   danh sách trang và form đã crawl.
4. Chỉ ra payload XSS trong bằng chứng hiển thị dạng chữ (đã escape), không chạy.

## 4. Lịch sử
- Web: trang **Lịch sử** (`/scans`) hiện cả lần quét từ CLI lẫn Web vì dùng chung `scanner.db`; thử nút **Xóa** trên một lần quét.
- CLI: `python -X utf8 -m scanner history`, `python -X utf8 -m scanner show 1`.

## 5. Xuất báo cáo
- Web: trên trang kết quả bấm **Tải báo cáo HTML** và **Tải báo cáo PDF**.
- CLI:
```powershell
python -X utf8 -m scanner report 1 -o bao_cao.html
python -X utf8 -m scanner report 1 -o bao_cao.pdf
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --report bao_cao_moi.pdf
```
Chỉ ra: trang bìa (mục tiêu, thời gian, cấu hình, plugin đã chạy), bảng theo mức độ và theo loại, chi tiết từng phát hiện,
dấu tiếng Việt hiển thị đúng trong PDF. Mẫu có sẵn: `docs/ket_qua_tuan7/bao_cao_mau.html` và `.pdf`.

## 6. Kiểm thử và điểm cần nhấn mạnh
```powershell
python -X utf8 -m pytest -q
```
- Các test chạy với máy chủ cục bộ, không cần Docker/Internet; có test chứng minh `<script>` trong evidence bị escape.
- An toàn: chỉ lab, chỉ nghe 127.0.0.1, payload không phá hủy, hạn mức request, CSRF và CSP trên Web UI, cookie không lưu vào CSDL.
- Hạn chế trung thực: chưa time-based/UNION SQLi, chưa DOM XSS, chưa thử DVWA/Juice Shop (chờ Docker), chưa so sánh với OWASP ZAP.

## 7. Kế hoạch tiếp theo (tuần 8-9)
Cài Docker, thử DVWA/Juice Shop, sửa theo góp ý, lập bảng kết quả thực nghiệm và so sánh với OWASP ZAP.

## Xử lý sự cố nhanh
- Cổng bận: `python -X utf8 -m scanner.web --port 5001`.
- Quét báo "Không tải được trang nào": mini lab chưa chạy hoặc sai cổng.
- PDF mất dấu: kiểm tra có `C:\Windows\Fonts\arial.ttf` hoặc đặt font TTF vào `scanner/fonts/`.
