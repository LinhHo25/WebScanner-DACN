# Kết quả thử nghiệm trên lab thật (DVWA và OWASP Juice Shop)

Ngày chạy: 28/11/2026 (tuần 7). Máy: Windows 11, Docker Desktop 29.9.3 (Compose 5.7.1). Chỉ gửi request tới `127.0.0.1`.

## Phiên bản lab

| Ứng dụng | Image | Digest (`docker image inspect`) | Ghi chú |
|---|---|---|---|
| DVWA | `vulnerables/web-dvwa:latest` | `sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | Apache 2.4.25, image tạo 12/10/2018; mức bảo mật **low** |
| OWASP Juice Shop | `bkimminich/juice-shop:latest` | `sha256:adaf6a6ca50f772dff7d2fe56972c659e81a61e0dbbe607c2b39fefd436e6153` | v20.4.0-SNAPSHOT (`/rest/admin/application-version`), image tạo 19/11/2026 |

## Lệnh đã chạy

```powershell
python -X utf8 lab/setup_dvwa.py                       # cài DVWA, đăng nhập, security=low, in cookie
$c = python -X utf8 lab/setup_dvwa.py --quiet          # chạy lại trước mỗi lần quét để dọn guestbook

# 1. DVWA, đã đăng nhập (JSON; text/HTML/PDF xuất từ cùng lần quét bằng `show` và `report`)
python -X utf8 -m scanner scan http://127.0.0.1:8081/ --cookie $c --exclude "setup\.php|security\.php|logout" `
  --delay 0.05 --max-depth 3 --max-pages 80 --format json -o docs/ket_qua_lab/dvwa_ket_qua.json
# 2. DVWA, không cookie (chỉ kiểm tra cờ cookie của trang đăng nhập)
python -X utf8 -m scanner scan http://127.0.0.1:8081/ --checks headers --max-depth 0
# 3. Juice Shop nguyên trạng
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --max-depth 3 --max-pages 50 --format json
# 4. Juice Shop, thêm URL do người dùng cung cấp
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --max-depth 3 --max-pages 50 `
  --seed-url "http://127.0.0.1:3000/rest/products/search?q=test" --format json
```
Ngoài CLI còn một lần quét DVWA qua Web UI thật (`python -m scanner.web`, độ sâu 2, 40 trang, cùng cookie và exclude):
cho cùng 116 phát hiện (4 HIGH, 59 MEDIUM, 52 LOW, 1 INFO); ảnh ở `docs/anh_giao_dien/dvwa_web_ket_qua.png`.

Tệp kết quả: `dvwa_ket_qua.{txt,json}`, `dvwa_bao_cao.{html,pdf}`, `dvwa_khong_dang_nhap_cookie.txt`,
`juiceshop_ket_qua.{txt,json}`, `juiceshop_bao_cao.html`, `juiceshop_seed_ket_qua.{txt,json}`.

## Ma trận DVWA (security = low)

Quét có đăng nhập: 26 trang, 13 form, 116 phát hiện (HIGH 4, MEDIUM 59, LOW 52, INFO 1), khoảng 75 giây.
Phiên giữ nguyên suốt lần quét: không có trang `login.php` nào xuất hiện trong danh sách trang đã crawl, `security=low` không đổi.

| Mong đợi | Kết quả | Ghi chú |
|---|---|---|
| SQLi `/vulnerabilities/sqli/?id=` | Phát hiện (HIGH, dựa trên lỗi MariaDB) | |
| SQLi mù `/vulnerabilities/sqli_blind/?id=` | Phát hiện (HIGH, so sánh đúng/sai) | Chỉ được sau khi sửa lỗi (xem dưới) |
| XSS phản chiếu `/vulnerabilities/xss_r/?name=` | Phát hiện (MEDIUM) | |
| XSS lưu trữ `/vulnerabilities/xss_s/` | Phát hiện (HIGH) | |
| Thiếu header bảo mật | Phát hiện: CSP, X-Frame-Options (MEDIUM), Referrer-Policy, X-Content-Type-Options (LOW) | 103 phát hiện trên 26 trang; lặp lại theo từng trang |
| Cờ cookie PHPSESSID | Phát hiện khi quét không cookie (HttpOnly, SameSite, Secure; trang `login.php`) | Chỉ thấy khi server gửi `Set-Cookie`; khi đã đưa sẵn cookie thì không có Set-Cookie nên không kiểm tra được |
| `phpinfo.php` | Phát hiện (MEDIUM) | |
| Directory listing `/config/`, `/docs/` | Phát hiện (MEDIUM) | Cộng thêm `/vulnerabilities/` |
| Directory listing `/external/` | **Bỏ sót lần 28/11; đã phát hiện sau khi sửa ngày 06/12** | `external/` không nằm trong danh sách thư mục thường gặp (xem mục "Sửa `/external/`" cuối tài liệu) |
| `robots.txt` | Phát hiện (INFO) | |
| XSS DOM `/vulnerabilities/xss_d/` | **Bỏ sót (giới hạn thiết kế)** | Công cụ không chạy JavaScript |
| SQLi time-based | Không kiểm tra (giới hạn thiết kế) | Không dùng payload gây trễ |
| Lỗ hổng ngoài phạm vi plugin (command injection `exec/`, CSRF, upload, file inclusion, brute force, captcha) | Không phát hiện, đúng với phạm vi bốn plugin | `exec/` gây một lỗi ReadTimeout (ping chậm), vô hại |

Phát hiện ngoài danh sách mong đợi (đã kiểm tra thủ công là thật, không phải dương tính giả):
- SQLi ở `brute/?username=` (DVWA Brute Force ghép trực tiếp tên đăng nhập vào câu SQL).
- XSS phản chiếu ở `csp/` (tham số `include` được in vào `<script src='...'>`).
- XSS phản chiếu ở `brute/` và `sqli/`: payload được phản chiếu nằm trong thông báo lỗi SQL; thật nhưng là hệ quả của SQLi.

Dương tính giả: 0 trong lần quét này. Âm tính giả: `external/` listing, XSS DOM.

## Ma trận Juice Shop (SPA)

| Mong đợi | Kết quả | Ghi chú |
|---|---|---|
| Thiếu header CSP, Referrer-Policy | Phát hiện (1 MEDIUM, 1 LOW) | Juice Shop đã gửi X-Frame-Options và X-Content-Type-Options |
| `robots.txt` | Phát hiện (INFO) | |
| Thư mục `/ftp/` có listing | Phát hiện (MEDIUM) | Sau khi sửa lỗi (xem dưới) |
| Trang/form của ứng dụng | Chỉ crawl được 1 trang (trang gốc) | HTML của SPA không chứa link/form; hạn chế đã biết của crawler HTML |
| XSS, SQLi | Không phát hiện nếu quét nguyên trạng | Không có điểm chèn nào để thử |
| Quét thêm `--seed-url ".../rest/products/search?q=test"` | Phát hiện SQLi (HIGH, lỗi SQLite) ở tham số `q` | URL do người dùng cung cấp thủ công, không phải crawler tự tìm ra |

Dương tính giả: 0. Các lỗi của Juice Shop nằm ở phía API/JavaScript (XSS DOM, `#/search?q=`, v.v.) vượt khả năng của crawler HTML.

## Lỗi công cụ tìm ra khi chạy lab (đã sửa, đều có kiểm thử)

1. SQLi mù ở DVWA bị bỏ sót: (a) ô trống bị điền "test", không có trong CSDL nên điều kiện đúng/sai cho cùng trang "MISSING";
   (b) trang lớn chỉ khác một câu, tỉ lệ giống nhau luôn >0,95; (c) token CSRF ẩn đổi mỗi lần tải. Sửa: thử lại với giá trị `1`,
   so sánh chính xác sau khi bỏ giá trị ô ẩn khi trang ổn định tuyệt đối.
2. Cờ cookie PHPSESSID không được kiểm tra vì DVWA đặt cookie ở phản hồi 302, còn crawler chỉ đọc phản hồi cuối. Sửa: gom `Set-Cookie`
   của cả các bước chuyển hướng.
3. Listing của Juice Shop (`serve-index`, tiêu đề `listing directory /ftp`) không khớp mẫu nhận dạng; `ftp/` chưa nằm trong danh sách
   thư mục thường gặp. Sửa: thêm mẫu và thư mục.
4. Biểu thức chính quy có ký tự điều khiển lạc (backspace) do lỗi soạn thảo, làm hàm chuẩn hóa không hoạt động; đã loại bỏ.

## Giới hạn thiết kế (không lách)
- Không chạy JavaScript: không có XSS DOM, không crawl SPA.
- Không có SQLi time-based/UNION, không có command injection.
- Crawler không tự đăng nhập: cần `--cookie` (dùng `lab/setup_dvwa.py`).
- DVWA phải được `--exclude` các trang `setup.php`, `security.php`, `logout` để không phá phiên/CSDL.
- So sánh với OWASP ZAP: xem `experiments/KET_QUA_THUC_NGHIEM.md` (tuần 9).

## Bổ sung tuần 8: Juice Shop với `--js-discovery` và DVWA mức Medium

Ngày chạy: 30/11/2026. Chỉ gửi request tới `127.0.0.1`.

### Juice Shop với `--js-discovery`
```powershell
python -X utf8 -m scanner scan http://127.0.0.1:3000/ --js-discovery --no-save
```
- Crawler tải các file `<script src>` cùng origin (có `main.js` khoảng 1,8 MB), tìm chuỗi đường dẫn (kể cả template literal), lọc đường dẫn nguy hiểm và `--exclude`, rồi GET tối đa 60 endpoint: 61 trang, 157 request, khoảng 3,5 giây.
- `/rest/products/search?q=` **được tự tìm ra, không cần `--seed-url`**; SQLi (HIGH) ở tham số `q` được phát hiện.
- Không phát hiện XSS (XSS của Juice Shop là DOM-based, giới hạn thiết kế). Số cảnh báo thiếu header tăng vì mỗi endpoint API là một "trang" (lặp lại theo từng URL).
- Chưa kiểm tra thủ công toàn bộ danh sách endpoint; số endpoint bị giới hạn ở 60 nên một số endpoint có thể không được thử.

### DVWA mức Medium (đăng nhập, `--max-depth 3 --max-pages 80`, 26 trang, 411 request, khoảng 115 giây)

| Mong đợi | Kết quả |
|---|---|
| SQLi `sqli/?id=` (POST ở mức Medium) | Phát hiện (HIGH) |
| SQLi mù `sqli_blind/?id=` | Phát hiện (HIGH) |
| XSS phản chiếu `xss_r/?name=` | Phát hiện (MEDIUM) |
| XSS lưu trữ `xss_s/` | Phát hiện (HIGH) |
| XSS DOM `xss_d/` | Bỏ sót (giới hạn thiết kế) |
| SQLi `brute/?username=` (có ở mức Low) | Không còn phát hiện; DVWA Medium đã escape ký tự đặc biệt tại điểm này (chưa xác minh thủ công thêm) |
| Listing `config/`, `docs/`, `vulnerabilities/`; `phpinfo.php`; `robots.txt` | Phát hiện như mức Low |

Không phát hiện lỗi công cụ cần sửa ở lượt chạy này. Sau lượt chạy, DVWA được đặt lại về mức Low. Kết quả `/external/` xem mục tiếp theo.

## Sửa âm tính giả `/external/` (tuần 8, 06/12/2026)

Nguyên nhân: danh sách `COMMON_DIRS` không có `external/`, còn thư mục suy ra từ trang crawl thì `external/` không có trang nào nằm trong,
đồng thời `MAX_DIRS = 40` có thể cắt bớt. Regex nhận dạng listing vẫn khớp đúng (title `Index of /external`). Sửa theo hướng tổng quát, không đặc biệt hóa DVWA:

1. Thư mục suy ra từ **URL trang đã crawl và các link trong trang** được thử trước, danh sách đoán (`COMMON_DIRS`) thử sau; vì vậy `MAX_DIRS` (nâng lên 100) chỉ cắt phần đoán.
2. `COMMON_DIRS` mở rộng từ 28 lên 57 tên phổ biến (`external/`, `vendor/`, `includes/`, `lib/`, `assets/`, `uploads/`, `backup/`, `cache/`, `src/`, `downloads/`...).
3. Mới: dò **bản sao lưu của file mã nguồn**: file trong listing có đuôi kiểu sao lưu (`.bak`, `.old`, `~`, `.inc`...) và file script PHP đã thấy cộng hậu tố (`.bak`, `~`, `.old`, `.orig`, `.save`, `.swp`), ưu tiên tên giống cấu hình, tối đa 60 request.
   Chỉ báo khi nội dung là mã PHP thô (`<?php`) hoặc file tạm vim và không giống baseline soft 404, nên máy chủ soft 404 không gây dương tính giả (có test).

Quét lại DVWA mức Low cùng tham số như bảng trên (26 trang, 478 request, khoảng 77 giây; `dvwa_ket_qua_sau_sua_external.json`):

| Chỉ số | Trước (28/11) | Sau (06/12) |
|---|---|---|
| Tổng phát hiện | 116 (HIGH 4, MEDIUM 59, LOW 52, INFO 1) | 118 (HIGH 5, MEDIUM 60, LOW 52, INFO 1) |
| Listing `/external/` | bỏ sót | **phát hiện** (MEDIUM) |
| `config/config.inc.php.bak` (mã nguồn cấu hình có mật khẩu CSDL) | không dò | **phát hiện** (HIGH); đã xác nhận thủ công bằng `curl`, nội dung trả về là `<?php ... $DBMS ...` |
| Phát hiện khác | giữ nguyên | giữ nguyên |

Không thấy dương tính giả mới. Kiểm thử: `tests/test_exposed_files_dirs.py` (máy chủ giả có và không có soft 404: listing thư mục thường gặp và thư mục đã crawl, ưu tiên khi `MAX_DIRS` nhỏ, bản sao lưu, hạn mức request).
