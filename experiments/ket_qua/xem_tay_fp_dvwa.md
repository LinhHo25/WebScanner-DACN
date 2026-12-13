# Xem tay các phát hiện không khớp ground truth (DVWA mức Low, 13/12/2026)

Phạm vi: toàn bộ "FP ứng viên" do `cham_diem.py` liệt kê cho cả hai công cụ. Cách xem: gọi lại bằng `curl` có cookie đăng nhập
(admin/password, security=low) và đối chiếu với bằng chứng ZAP ghi trong `zap_dvwa_raw.json`. Với nhóm cảnh báo lớp "other" của ZAP
(thông tin, không thuộc lớp nào trong ground truth) chỉ kiểm tra mẫu như ghi ở cột "Cách xem", phần còn lại tin vào bằng chứng của ZAP.

## WebScanner-DACN (3 lần chạy, kết quả giống nhau)
Không có FP ứng viên nào (19/19 phát hiện sau gộp trùng đều khớp ground truth). Lưu ý: 4 trong 19 phát hiện này khớp mục `bo_sung`
(SQLi và XSS ở `brute/`, XSS ở `csp/` và `sqli/`) vốn được nhóm bổ sung vào ground truth từ những lần quét trước (tuần 6-7) sau khi
kiểm tra tay; vì vậy "precision 100%" của WebScanner có phần thiên lệch có lợi và không nên đọc là công cụ không bao giờ báo sai.

## OWASP ZAP (Active Scan dừng ở 60%, 267 cảnh báo thô, 70 phát hiện sau gộp)
| Nhóm | Số | Kết luận | Cách xem |
|---|---|---|---|
| Absence of Anti-CSRF Tokens ở xss_s, upload, exec, weak_id, javascript, captcha, csp | 7 | **Đúng (có thật)**; thêm vào ground truth `bo_sung` | curl: mỗi trang có form và không có `user_token` |
| Cookie No HttpOnly Flag (`dvwaSession`) | 1 | **Đúng (có thật)**; thêm `bo_sung` | curl -i POST /vulnerabilities/weak_id/: `Set-Cookie: dvwaSession=1` không cờ nào |
| XSS (Reflected) ở xss_s, tham số txtName và mtxMessage | 2 | **Đúng nhưng ZAP gọi tên lớp khác**: payload nằm trong phản hồi của POST; đây chính là lỗi XSS lưu trữ đã có trong ground truth (`xss_s`) | alert của ZAP có payload `<scrIpt>alert(1)` trong evidence; không đổi ground truth vì cùng một lỗ hổng |
| XSS (DOM Based) ở xss_d | 1 | **Đúng, trúng mục chính `xss_d`** nhưng bị tính FN/FP vì alert của ZAP không có tên tham số (quy tắc khớp đòi giao tham số) | URL alert nằm đúng /vulnerabilities/xss_d |
| XSS (DOM Based) ở xss_r | 1 | **Chưa xác minh được** (cần trình duyệt chạy JavaScript); giữ là FP ứng viên | không kiểm tra bằng curl được |
| Server Leaks Version Information via "Server" header | 22 | Thật nhưng chỉ là lộ thông tin mức thấp (`Server: Apache/2.4.25 (Debian)`), lớp "other" | curl -I |
| User Controllable HTML Element Attribute (Potential XSS) | 11 | Cảnh báo kiểu heuristic (tên nút/trường form như Submit, Change được phản chiếu); nhóm không chứng minh được khai thác; giữ là FP ứng viên | chỉ đọc bằng chứng ZAP |
| Information Disclosure - Sensitive Information in URL | 4 | Thật (brute/ và csrf/ gửi username, password qua GET) nhưng là thiết kế của DVWA, lớp "other" | đọc URL alert |
| Còn lại (In Page Banner, Debug Error Messages, Cross-Domain JS, CSP directive, Suspicious Comments, Private IP, Authentication Request) | 9 | Thông tin, lớp "other"; không xác minh sâu | tin bằng chứng của ZAP |

Ảnh hưởng đến số liệu (xem `KET_QUA_THUC_NGHIEM.md`): sau khi thêm 8 mục `bo_sung`, precision của ZAP "chỉ lớp có trong ground truth" là 20/24 (theo quy tắc cố định);
nếu tính cả 3 phát hiện trên được xác nhận là có thật nhưng lệch lớp/tham số (2 XSS ở xss_s, 1 DOM ở xss_d) thì 23/24. Nhóm ghi **cả hai** số, số theo quy tắc là số chính.
