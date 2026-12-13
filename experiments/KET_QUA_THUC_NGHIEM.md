# Kết quả thực nghiệm: WebScanner-DACN so với OWASP ZAP (13/12/2026)

Đọc cùng `KE_HOACH_THUC_NGHIEM.md` (phương pháp, cấu hình, cách chấm). Mọi số trong tệp này lấy từ các tệp trong `ket_qua/`
(sinh bằng `cham_diem.py` và `tong_hop.py`); không số nào được làm tròn có lợi hay chỉnh sau khi xem kết quả.

**Điều quan trọng nhất cần đọc trước: Active Scan của ZAP trên DVWA chỉ chạy được 60% (khoảng 89 phút) rồi bị nhóm dừng tay; trên Juice Shop chỉ
35% (giới hạn 10 phút). Số liệu của ZAP vì vậy là kết quả MỘT PHẦN. ZAP có thể còn phát hiện thêm nếu chạy trọn vẹn, nên mọi chỗ ZAP "không phát hiện"
dưới đây phải đọc là "chưa phát hiện trong phần đã chạy".**

## 1. Cách chạy
| | WebScanner-DACN | OWASP ZAP 2.17.1 (`ghcr.io/zaproxy/zaproxy:stable`) |
|---|---|---|
| DVWA Low | 3 lần chạy liên tiếp, cấu hình cố định của `chay_thuc_nghiem.py` (độ sâu 3, 80 trang, 400 yêu cầu/plugin chủ động, bốn plugin mặc định) | 1 lần: Spider (tối đa 3 phút, xong) rồi Active Scan chính sách mặc định, đặt giới hạn 240 phút, **dừng tay ở 60% lúc 22:20 sau khoảng 89 phút** |
| Juice Shop | 3 lần, `--js-discovery` | 1 lần: Spider xong, Active Scan giới hạn 10 phút, **bị cắt ở 35%** |
| Cookie/loại trừ | cookie `setup_dvwa.py`; loại trừ setup.php, security.php, logout | cùng cookie (luật Replacer) và cùng mẫu loại trừ |
Hai công cụ chạy tuần tự trên DVWA (setup_dvwa.py đặt lại CSDL trước mỗi lần). Ngoại lệ: ba lần quét Juice Shop bằng WebScanner (mỗi lần khoảng 3 giây) chạy trong lúc ZAP đang quét DVWA; hai mục tiêu là hai container khác nhau nên coi như không nhiễu nhau, nhưng đây không đúng "tuần tự tuyệt đối" của kế hoạch.
Lần chạy ZAP đầu tiên (giới hạn 60 phút) bị nhóm hủy ở khoảng 30% sau 32 phút vì tốc độ cho thấy sẽ không kịp; không dùng kết quả của lần đó.
Dừng tay ZAP: script `chay_zap.py` đặt giới hạn 240 phút nên không tự cắt; nhóm gọi API `ascan/action/stop` ở 60%. Script lúc đó ghi nhầm `bi_cat_do_het_gio.active=false` vì sau lệnh stop ZAP báo 100%; meta trong `zap_dvwa_raw.json` đã được sửa tay (trường `ghi_chu`), script đã sửa để đọc phần trăm trước khi dừng.

## 2. Quy tắc chấm (chốt trước khi chạy)
Như `cham_diem.py`. Quyết định thêm ở tuần 9: báo **hai** precision cho cả hai công cụ: (a) trên mọi phát hiện sau gộp trùng; (b) chỉ trên các phát hiện thuộc lớp có mặt trong ground truth (bỏ lớp "other" như lộ phiên bản máy chủ, bình luận đáng ngờ). Recall chỉ tính trên mục `chinh`.
Ground truth DVWA được bổ sung 8 mục `bo_sung` ngày 13/12 sau khi xem tay (7 trang thiếu mã chống CSRF, cookie `dvwaSession` thiếu cờ; ghi trong `nhat_ky_thay_doi` của `ground_truth_dvwa.json`); mục chính vẫn 22; cả hai công cụ đã được chấm lại. Chi tiết xem tay: `ket_qua/xem_tay_fp_dvwa.md`.

## 3. DVWA mức Low
### 3.1 Ba lần chạy của WebScanner (ổn định)
| Lần | Trang | Yêu cầu | Thời gian (s) | Phát hiện thô | Sau gộp | TP | FN | TP bổ sung | FP ứng viên |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 26 | 478 | 77,9 | 118 | 19 | 15 | 7 | 4 | 0 |
| 2 | 26 | 478 | 75,7 | 118 | 19 | 15 | 7 | 4 | 0 |
| 3 | 26 | 478 | 77,2 | 118 | 19 | 15 | 7 | 4 | 0 |
Danh sách phát hiện giống hệt nhau ở ba lần; chỉ thời gian dao động (75,7 đến 77,9 giây). Không đo được sự dao động lớn hơn vì quét thụ động và payload cố định.

### 3.2 Hai công cụ
| Chỉ số | WebScanner (lần 1) | OWASP ZAP (một phần, 60%) |
|---|---|---|
| Phát hiện sau gộp trùng | 19 | 70 |
| TP / FN trên 22 mục chính | 15 / 7 | 8 / 14 |
| TP bổ sung (đúng, ngoài mục chính) | 4 | 12 |
| FP ứng viên | 0 | 50 |
| Precision, mọi phát hiện | 100,0% (19/19) | 28,6% (20/70) |
| Precision, chỉ lớp có trong ground truth | 100,0% (19/19) | 83,3% (20/24) |
| Recall (22 mục chính) | 68,2% | 36,4% |
| Recall trong phạm vi bốn plugin (17 mục) | 88,2% (15/17) | 35,3% (6/17) |
| Yêu cầu HTTP | 478 | không ghi lại được (xem mục 6) |
| Thời gian | khoảng 77 giây | khoảng 89 phút, chưa xong |
| URL/trang duyệt được | 26 trang | 57 URL |
Sau xem tay (`xem_tay_fp_dvwa.md`), có 3 phát hiện của ZAP là lỗi có thật nhưng bị chấm sai theo quy tắc cố định: XSS ở `xss_s` (ZAP gọi là "Reflected", ground truth là "stored") và XSS DOM ở `xss_d` (alert của ZAP không có tên tham số). Nếu tính các mục này thì ZAP có 10/22 TP (recall 45,5%; trong phạm vi plugin 7/17 = 41,2%) và precision trong lớp ground truth là 23/24 (95,8%). Số theo quy tắc cố định (bảng trên) là số chính; số sau xem tay chỉ để tham khảo. Nhóm không áp dụng điều chỉnh tương tự cho WebScanner vì không có mục nào tương ứng.

### 3.3 Theo lớp (mục chính: TP/FN; phát hiện: đúng/FP ứng viên)
| Lớp | WebScanner TP/FN | WebScanner đúng/FP | ZAP TP/FN | ZAP đúng/FP |
|---|---|---|---|---|
| sqli | 2/0 | 3/0 | 2/0 | 3/0 |
| xss_reflected | 1/0 | 4/0 | 1/0 | 4/2 |
| xss_stored | 1/0 | 1/0 | 0/1 | 0/0 |
| xss_dom | 0/1 | 0/0 | 0/1 | 0/2 |
| command_injection | 0/1 | 0/0 | 1/0 | 1/0 |
| file_inclusion | 0/1 | 0/0 | 1/0 | 1/0 |
| csrf | 0/1 | 0/0 | 0/1 | 7/0 |
| directory_listing | 4/2 | 4/0 | 0/6 | 0/0 |
| exposed_file | 2/0 | 2/0 | 0/2 | 0/0 |
| robots_txt | 1/0 | 1/0 | 0/1 | 0/0 |
| missing_security_header | 4/1 | 4/0 | 3/2 | 3/0 |
| insecure_cookie (không có mục chính) | - | 0/0 | - | 1/0 |
| other (ngoài ground truth) | - | 0/0 | - | 0/46 |
Biểu đồ: `ket_qua/bieu_do_dvwa_theo_lop.png` (số mục chính phát hiện được theo lớp).

### 3.4 Nhận xét
- **Cả hai** phát hiện đủ SQL Injection (2/2) và XSS phản chiếu (1/1) của DVWA.
- **ZAP hơn ở bề rộng**: chỉ ZAP phát hiện command injection và file inclusion (hai lớp nằm ngoài bốn plugin của nhóm), 7 trang thiếu mã chống CSRF, cookie `dvwaSession` thiếu cờ, và (sau xem tay) XSS DOM; ZAP cũng đưa ra nhiều cảnh báo thông tin (lộ phiên bản máy chủ, thông tin nhạy cảm trên URL) mà công cụ của nhóm không có luật tương ứng. Số FP ứng viên cao của ZAP chủ yếu là các cảnh báo thông tin nằm ngoài ground truth (46/50), không phải lỗi sai rõ ràng.
- **WebScanner hơn trong phần đã so sánh** ở: listing thư mục (4/6 so với 0/6), tệp bị lộ (2/2 so với 0/2), robots.txt, XSS lưu trữ theo quy tắc chấm, và nhanh hơn rất nhiều (khoảng 77 giây so với 89 phút chưa xong). **Cần đọc kèm hai thận trọng**: (1) ZAP mới chạy 60%, các luật như Directory Browsing hay tìm tệp ẩn có thể chưa tới lượt hoặc đơn giản ZAP không coi robots.txt là lỗ hổng, nên không kết luận ZAP "không phát hiện được"; (2) ground truth do nhóm lập sau khi đã quét thử nhiều lần bằng công cụ của chính mình (mục listing, tệp .bak, robots.txt ưu ái lớp của WebScanner), và 4 phát hiện đúng của WebScanner khớp mục `bo_sung` do chính nhóm thêm từ trước.
- Precision 100% của WebScanner không có nghĩa không bao giờ báo sai: ground truth đã chứa sẵn những mục mà công cụ từng báo và được kiểm tay (xem `xem_tay_fp_dvwa.md`).
- Cả hai bỏ sót CSRF ở `csrf/` (trang dùng form GET; ZAP báo thiếu mã CSRF ở bảy trang khác nhưng không báo ở trang này; nhóm chưa xác minh lý do) và hai bên đều không có XSS DOM theo quy tắc cố định.
- WebScanner bỏ sót listing `/dvwa/` và `/hackable/`, XSS DOM, command injection, file inclusion, CSRF, và tiêu đề Permissions-Policy: bảy FN, trong đó năm mục nằm ngoài phạm vi thiết kế và hai listing là sót thật.

## 4. Juice Shop
Ground truth nhỏ `ground_truth_juiceshop.json`: 8 mục chính + 4 mục bổ sung, lập từ `challenges.yml` của chính image đang chạy (118 thử thách) và kiểm bằng curl trước khi chạy hai công cụ. XSS (cần trình duyệt) nằm ngoài ground truth. **Ground truth này nhỏ nên chỉ dùng để mô tả, không dùng để kết luận mạnh.**
| Chỉ số | WebScanner (3 lần giống nhau) | OWASP ZAP (một phần, 35%) |
|---|---|---|
| Trang/URL duyệt được | 61 trang | 95 URL |
| Yêu cầu HTTP | 198 | 2058 (tổng tin nhắn của ZAP, gồm spider và active) |
| Thời gian | khoảng 3 giây | 647 giây (bị cắt) |
| Phát hiện sau gộp trùng | 5 | 72 |
| TP / FN (8 mục chính) | 2 / 6 | 0 / 8 |
| TP bổ sung | 3 | 1 |
| Precision, mọi phát hiện / chỉ lớp có trong ground truth | 100% (5/5) / 100% (5/5) | 1,4% (1/72) / 100% (1/1) |
| Recall | 25,0% | 0,0% |
WebScanner phát hiện SQLi ở `/rest/products/search?q=` và listing `/ftp`, bỏ sót listing `/support/logs`, `/encryptionkeys`, ba tệp lộ (`/metrics`, `/ftp/acquisitions.md`, `/encryptionkeys/premium.key`) và SQLi đăng nhập (POST JSON). ZAP (35%) chỉ báo thiếu CSP; 71 phát hiện còn lại đều là "Cross-Domain Misconfiguration" (CORS `Access-Control-Allow-Origin: *`, có thật theo curl) nằm ngoài ground truth. ZAP đã thấy cả thư mục `/ftp` và các tệp trong đó khi spider, nhưng chưa có cảnh báo SQLi hay listing ở 35% đã chạy. **So sánh ở Juice Shop không công bằng và chưa đủ kết luận**: ZAP bị cắt sớm, không bật AJAX spider, ground truth chỉ 8 mục.

## 5. Hạn chế
- ZAP chưa chạy xong (60% và 35%); số của ZAP là cận dưới. Chưa chạy lại vì mỗi lần cần hơn 2 giờ.
- Ground truth DVWA do nhóm lập sau khi đã quét thử (thiên lệch có lợi cho WebScanner); mục `bo_sung` không làm tăng recall nhưng làm tăng precision của công cụ đã báo chúng.
- Ground truth Juice Shop chỉ 8 mục chính, không có XSS.
- Chỉ một lần chạy cho ZAP; ba lần của WebScanner cho kết quả giống hệt nên không ước lượng được độ dao động thật.
- Quy tắc khớp theo (lớp, đường dẫn, tham số) phạt các cảnh báo không có tham số hoặc gọi tên lớp khác (đã nêu ở mục 3.2).
- Số yêu cầu của ZAP trên DVWA không được ghi lại (xem mục 6).
- Xem tay lớp "other" của ZAP chỉ kiểm mẫu (header Server, thông tin trên URL); phần còn lại dựa vào bằng chứng ZAP.

## 6. Sự cố và điều chưa làm được
- Lần chạy ZAP DVWA đầu (giới hạn 60 phút) bị hủy ở 30% và chạy lại với giới hạn 240 phút; kết quả cuối vẫn là một phần vì hết thời gian dành cho thực nghiệm.
- Script ghi sai cờ cắt và không lưu số request của ZAP DVWA (container bị xóa khi script xong; đã sửa script để lưu `so_request_zap` và `active_tien_do_phan_tram` cho lần sau, chỉ có hiệu lực với lần chạy Juice Shop).
- Chưa chạy DVWA Medium (tùy chọn trong kế hoạch).

## 7. Lặp lại
Xem mục 6 của `KE_HOACH_THUC_NGHIEM.md`. Lệnh bổ sung: `python -X utf8 experiments/cham_diem.py --ket-qua ... --json ... --md ...` (thêm `--ground-truth experiments/ground_truth_juiceshop.json` cho Juice Shop), `python -X utf8 experiments/tong_hop.py --muc-tieu dvwa`, `python -X utf8 experiments/ve_bieu_do.py --scanner ... --zap ... --ra ...` (cần `pip install matplotlib`).
Tệp kết quả: `scanner_{dvwa,juiceshop}_lan{1,2,3}.json` (+ `_diem.json/.md`), `zap_{dvwa,juiceshop}_raw.json` (cảnh báo thô), `zap_{dvwa,juiceshop}.json` (định dạng chung), `zap_*_diem.json/.md`, `xem_tay_fp_dvwa.md`, `bieu_do_dvwa_theo_lop.png`.
