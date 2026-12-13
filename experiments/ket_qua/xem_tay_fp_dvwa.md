# Xem tay các phát hiện không khớp ground truth (DVWA mức Low, 13/12/2026)

Phạm vi: toàn bộ "FP ứng viên" do `cham_diem.py` liệt kê cho cả hai công cụ. Cách xem: gọi lại bằng `curl` có cookie đăng nhập
(admin/password, security=low) và đối chiếu với bằng chứng ZAP ghi trong `zap_dvwa_raw.json`. Với nhóm cảnh báo lớp "other" của ZAP
(thông tin, không thuộc lớp nào trong ground truth) chỉ kiểm tra mẫu như ghi ở cột "Cách xem", phần còn lại tin vào bằng chứng của ZAP.

## WebScanner-DACN (3 lần chạy, kết quả giống nhau)
Không có FP ứng viên nào (19/19 phát hiện sau gộp trùng đều khớp ground truth). Lưu ý: 4 trong 19 phát hiện này khớp mục `bo_sung`
(SQLi và XSS ở `brute/`, XSS ở `csp/` và `sqli/`) vốn được nhóm bổ sung vào ground truth từ những lần quét trước (tuần 6-7) sau khi
kiểm tra tay; vì vậy "precision 100%" của WebScanner có phần thiên lệch có lợi và không nên đọc là công cụ không bao giờ báo sai.

## OWASP ZAP (Active Scan chạy trọn vẹn 100%, 559 cảnh báo thô, 97 phát hiện sau gộp, xem lại ngày 14/12/2026)
Lần chạy trọn vẹn cho ra đúng những nhóm cảnh báo đã xem tay ở lần chạy một phần (13/12), chỉ thêm số lượng và thêm các phát hiện đúng ở bốn mục (xem bên dưới).
"FP ứng viên" còn 71: 67 thuộc lớp "other", 2 XSS "Reflected" ở `xss_s`, 2 XSS DOM (ở `xss_d` và `xss_r`). Lưu ý: bước gộp trùng của `cham_diem.py` gộp theo (lớp, đường dẫn, tham số)
chứ không theo tên cảnh báo, nên số 67 là số cặp (đường dẫn, tham số) khác nhau chứ không phải số loại cảnh báo; một số cảnh báo thông tin cùng đường dẫn (ví dụ Timestamp Disclosure, Modern Web Application, Sub Resource Integrity) bị gộp vào cảnh báo cùng đường dẫn khác.
Nhóm không đổi quy tắc này sau khi thấy kết quả.

| Nhóm | Số | Kết luận | Cách xem |
|---|---|---|---|
| Absence of Anti-CSRF Tokens ở xss_s, upload, exec, weak_id, javascript, captcha, csp | 7 | **Đúng (có thật)**; đã nằm trong ground truth `bo_sung` từ 13/12 | curl: mỗi trang có form và không có `user_token` |
| Cookie No HttpOnly Flag (`dvwaSession`) | 1 | **Đúng (có thật)**; đã nằm trong `bo_sung` | curl -i POST /vulnerabilities/weak_id/ |
| XSS (Reflected) ở xss_s, tham số txtName và mtxMessage | 2 | **Đúng nhưng ZAP gọi tên lớp khác**: đây chính là lỗi XSS lưu trữ `xss_s` đã có trong ground truth | evidence của ZAP có payload `<scrIpt>alert(1)` trong phản hồi POST |
| XSS (DOM Based) ở xss_d | 1 | **Đúng, trúng mục chính `xss_d`** nhưng bị chấm FN/FP vì alert của ZAP không có tên tham số | URL alert nằm đúng /vulnerabilities/xss_d |
| XSS (DOM Based) ở xss_r | 1 | **Chưa xác minh được** (cần trình duyệt chạy JavaScript); giữ là FP ứng viên | không kiểm tra bằng curl được |
| Server Leaks Version Information via "Server" header | 22 | Thật nhưng chỉ là lộ thông tin mức thấp (`Server: Apache/2.4.25 (Debian)`, curl lại ngày 14/12), lớp "other" | curl -I |
| User Agent Fuzzer | 21 | Cảnh báo thông tin của ZAP (đổi User-Agent thấy phản hồi khác); không phải lỗ hổng; lớp "other" | đọc bằng chứng ZAP |
| User Controllable HTML Element Attribute (Potential XSS) | 11 | Cảnh báo kiểu heuristic; không chứng minh được khai thác; giữ là FP ứng viên | chỉ đọc bằng chứng ZAP |
| Information Disclosure - Sensitive Information in URL | 4 | Thật (brute/ và csrf/ gửi username, password qua GET) nhưng là thiết kế của DVWA, lớp "other" | đọc URL alert |
| Còn lại (In Page Banner 3, Authentication Request, Cross-Domain JS, Debug Error Messages, CSP directive, Suspicious Comments, Private IP) | 10 | Thông tin, lớp "other"; không xác minh sâu | tin bằng chứng của ZAP |

So với lần chạy một phần (60%), lần chạy trọn vẹn chỉ thêm các phát hiện Directory Browsing: sáu thư mục (`/docs/`, `/dvwa/`, `/vulnerabilities/` là ba mục chính; `/dvwa/css/`, `/dvwa/images/`, `/dvwa/js/` khớp ba mục `bo_sung` đã có); curl lại bốn trong sáu địa chỉ (`/docs/`, `/vulnerabilities/`, `/dvwa/css/`, `/dvwa/js/`) thấy tiêu đề "Index of". Command injection ở `exec/` (tham số `ip`, phản hồi chứa `root:x:0:0`) và Path Traversal ở `fi/?page=/etc/passwd` (cũng chứa `root:x:0:0`) đã có từ lần chạy một phần.
Không có phát hiện đúng mới nào ngoài ground truth cần thêm vào mục `bo_sung`; ground truth không đổi.

Ảnh hưởng đến số liệu (xem `KET_QUA_THUC_NGHIEM.md`): theo quy tắc cố định, precision của ZAP trong các lớp có ground truth là 26/30 (86,7%); nếu tính thêm 3 phát hiện đã xác nhận có thật nhưng lệch lớp/tham số
(2 XSS ở xss_s, 1 DOM ở xss_d) thì 29/30 (96,7%), recall 13/22 (59,1%), trong phạm vi bốn plugin 10/17 (58,8%). Số theo quy tắc là số chính.

Ghi chú về trạng thái DVWA sau lần quét của ZAP: Active Scan gọi `csrf/?password_new=...` (đổi mật khẩu bằng GET) nên mật khẩu `admin` trong CSDL đã bị ZAP đổi; phiên đăng nhập (cookie) vẫn hợp lệ đến cuối lần quét (script kiểm tra: `phien_dvwa_con_hop_le_cuoi = true`) và CSDL không bị đặt lại (bảng `users` còn 5 dòng; guestbook chỉ còn các dòng do ZAP chèn). Sau thực nghiệm đã chạy lại `setup_dvwa.py` để khôi phục.
