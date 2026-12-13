# Kết quả thực nghiệm: WebScanner-DACN so với OWASP ZAP (13/12/2026, ZAP chạy trọn vẹn ngày 14/12/2026)

Đọc cùng `KE_HOACH_THUC_NGHIEM.md` (phương pháp, cấu hình, cách chấm). Mọi số trong tệp này lấy từ các tệp trong `ket_qua/`
(sinh bằng `cham_diem.py` và `tong_hop.py`); không số nào được làm tròn có lợi hay chỉnh sau khi xem kết quả.

**Cập nhật 14/12/2026:** ZAP đã được chạy lại và chạy **trọn vẹn** (Active Scan 100%) trên cả hai mục tiêu; số liệu của ZAP trong tệp này là kết quả của lần chạy trọn vẹn đó.
Lần chạy một phần của tuần 9 (DVWA dừng tay ở 60% sau khoảng 89 phút, Juice Shop 35% sau 10 phút) được giữ lại ở `ket_qua/zap_mot_phan_tuan9/` chỉ để đối chiếu, không dùng để so sánh.
Khác biệt giữa hai lần chạy nằm ở mục 3.5 và 4. Phép so sánh vẫn có các hạn chế ở mục 5 (ground truth do nhóm lập, ZAP chạy một lần, không bật AJAX spider).

## 1. Cách chạy
| | WebScanner-DACN | OWASP ZAP 2.17.1 (`ghcr.io/zaproxy/zaproxy:stable`) |
|---|---|---|
| DVWA Low | 3 lần chạy liên tiếp, cấu hình cố định của `chay_thuc_nghiem.py` (độ sâu 3, 80 trang, 400 yêu cầu/plugin chủ động, bốn plugin mặc định) | 1 lần: Spider (tối đa 5 phút, xong sau khoảng 20 giây) rồi Active Scan chính sách mặc định, giới hạn 360 phút, **chạy xong 100% sau 104,6 phút** (cả lần chạy 105,3 phút), 48 luồng mỗi máy chủ (mặc định của image) |
| Juice Shop | 3 lần, `--js-discovery` | 1 lần: Spider xong, Active Scan giới hạn 240 phút, **chạy xong 100% sau 17,8 phút** (cả lần chạy 18,5 phút) |
| Cookie/loại trừ | cookie `setup_dvwa.py`; loại trừ setup.php, security.php, logout | cùng cookie (luật Replacer) và cùng mẫu loại trừ |
Các lần chạy của ZAP ngày 14/12 (00:27 đến 02:31) là lần thứ hai; trong lúc ZAP chạy không có công cụ nào khác gọi tới DVWA hoặc Juice Shop (WebScanner đã chạy xong từ trước; chỉ chạy kiểm thử và dựng báo cáo không liên quan tới hai lab, và quét mini lab ở cổng 8000 để chụp lại ảnh giao diện).
Cuối lần chạy DVWA script kiểm tra phiên: **phiên vẫn hợp lệ** (`phien_dvwa_con_hop_le_cuoi = true`). CSDL DVWA không bị đặt lại trong lúc quét (`setup.php` bị loại trừ). Một tác dụng phụ: Active Scan của ZAP gọi `csrf/?password_new=...` (đổi mật khẩu bằng GET) nên mật khẩu `admin` bị ZAP đổi; phiên đăng nhập không bị ảnh hưởng. Sau khi xong, `setup_dvwa.py` đã được chạy lại để khôi phục DVWA (mật khẩu mặc định, mức Low).
**Luật nào tốn thời gian:** không có luật bị treo. Thời gian dồn vào các luật nặng (tệp `ket_qua/zap_dvwa_thoi_gian_theo_luat.md`): DOM XSS chạy trình duyệt 15,9 phút, các luật dựa trên thời gian (Remote OS Command Injection time based 11,8 phút; SQLi time based của MySQL, MsSQL, Hypersonic mỗi luật 5 đến 6,5 phút), Server Side Template Injection (Blind) 6,4 phút. Các luật chạy lần lượt nên tổng thời gian luật (103,6 phút) xấp xỉ thời gian Active Scan. DVWA cố tình chèn độ trễ ở `brute/` khi đăng nhập sai. Nhóm không tăng số luồng và không tắt luật nào; chính sách vẫn là mặc định.
Lần chạy ZAP đầu tiên của tuần 9 (giới hạn 60 phút) bị hủy ở khoảng 30% sau 32 phút; lần hai bị dừng tay ở 60% (xem đầu tệp). Cả hai không dùng.
Sửa script `chay_zap.py` trong lần chạy này: lưu tạm cảnh báo mỗi 5 phút (`zap_dvwa_raw_tam.json`, `zap_juiceshop_raw_tam.json`), ghi `so_request_zap`, `active_tien_do_phan_tram`, thời gian Active Scan và số luồng vào `meta`. Phần ghi tiến độ theo luật trong script có lỗi nhỏ ở lần DVWA (không ghi được), nên tiến độ DVWA được lấy bằng script ngoài đọc API của ZAP (`zap_dvwa_plugin_tiendo.log`, `zap_dvwa_plugin_cuoi.json`); lỗi đã sửa cho lần Juice Shop (`zap_juiceshop_raw_tiendo.log`).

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
| Chỉ số | WebScanner (lần 1) | OWASP ZAP (trọn vẹn, 100%) | ZAP lần một phần (60%, tuần 9) |
|---|---|---|---|
| Phát hiện sau gộp trùng | 19 | 97 | 70 |
| TP / FN trên 22 mục chính | 15 / 7 | 11 / 11 | 8 / 14 |
| TP bổ sung (đúng, ngoài mục chính) | 4 | 15 | 12 |
| FP ứng viên | 0 | 71 | 50 |
| Precision, mọi phát hiện | 100,0% (19/19) | 26,8% (26/97) | 28,6% (20/70) |
| Precision, chỉ lớp có trong ground truth | 100,0% (19/19) | 86,7% (26/30) | 83,3% (20/24) |
| Recall (22 mục chính) | 68,2% | 50,0% | 36,4% |
| Recall trong phạm vi bốn plugin (17 mục) | 88,2% (15/17) | 52,9% (9/17) | 35,3% (6/17) |
| Yêu cầu HTTP | 478 | 10.961 (tổng thông điệp ZAP, gồm spider) | không ghi lại được |
| Thời gian | khoảng 77 giây | 105,3 phút (Active Scan 104,6 phút) | khoảng 89 phút, chưa xong |
| URL/trang duyệt được | 26 trang | 69 URL | 57 URL |
Sau xem tay (`xem_tay_fp_dvwa.md`), có 3 phát hiện của ZAP là lỗi có thật nhưng bị chấm sai theo quy tắc cố định: XSS ở `xss_s` (ZAP gọi là "Reflected", ground truth là "stored", hai tham số nhưng cùng một mục) và XSS DOM ở `xss_d` (alert của ZAP không có tên tham số). Nếu tính các mục này thì ZAP có 13/22 TP (recall 59,1%; trong phạm vi plugin 10/17 = 58,8%) và precision trong lớp ground truth là 29/30 (96,7%). Số theo quy tắc cố định (bảng trên) là số chính; số sau xem tay chỉ để tham khảo. Nhóm không áp dụng điều chỉnh tương tự cho WebScanner vì không có mục nào tương ứng.
**Thay đổi so với lần chạy một phần:** khi ZAP chạy hết, chỉ có thêm các phát hiện Directory Browsing (ba mục chính: `/docs/`, `/dvwa/`, `/vulnerabilities/`; ba mục `bo_sung`: `/dvwa/css/`, `/dvwa/images/`, `/dvwa/js/`), nên TP tăng từ 8 lên 11 và recall từ 36,4% lên 50,0%; phần còn lại là thêm cảnh báo thông tin lớp "other" (46 lên 67 cặp đường dẫn/tham số). Command injection và file inclusion đã được ZAP phát hiện từ trước mốc 60%. Kết luận chung không đổi: WebScanner vẫn cao hơn trên ground truth này, ZAP vẫn rộng hơn về lớp lỗ hổng.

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
| directory_listing | 4/2 | 4/0 | 3/3 | 6/0 |
| exposed_file | 2/0 | 2/0 | 0/2 | 0/0 |
| robots_txt | 1/0 | 1/0 | 0/1 | 0/0 |
| missing_security_header | 4/1 | 4/0 | 3/2 | 3/0 |
| insecure_cookie (không có mục chính) | - | 0/0 | - | 1/0 |
| other (ngoài ground truth) | - | 0/0 | - | 0/67 |
Biểu đồ: `ket_qua/bieu_do_dvwa_theo_lop.png` (số mục chính phát hiện được theo lớp).

### 3.4 Nhận xét
- **Cả hai** phát hiện đủ SQL Injection (2/2) và XSS phản chiếu (1/1) của DVWA.
- **ZAP hơn ở bề rộng**: chỉ ZAP phát hiện command injection và file inclusion (hai lớp nằm ngoài bốn plugin của nhóm), 7 trang thiếu mã chống CSRF, cookie `dvwaSession` thiếu cờ, và (sau xem tay) XSS DOM; ZAP cũng đưa ra nhiều cảnh báo thông tin (lộ phiên bản máy chủ, thông tin nhạy cảm trên URL) mà công cụ của nhóm không có luật tương ứng. Số FP ứng viên cao của ZAP (71) chủ yếu là các cảnh báo thông tin nằm ngoài ground truth (67/71), không phải lỗi sai rõ ràng.
- **WebScanner hơn trong lần so sánh này** ở: tệp bị lộ (2/2 so với 0/2), robots.txt (ZAP không coi là lỗ hổng), XSS lưu trữ theo quy tắc chấm, listing thư mục (4/6 so với 3/6, chênh lệch nhỏ), và nhanh hơn rất nhiều (khoảng 77 giây và 478 yêu cầu so với 105 phút và 10.961 thông điệp). **Cần đọc kèm một thận trọng:** ground truth do nhóm lập sau khi đã quét thử nhiều lần bằng công cụ của chính mình (mục listing, tệp .bak, robots.txt ưu ái lớp của WebScanner), và 4 phát hiện đúng của WebScanner khớp mục `bo_sung` do chính nhóm thêm từ trước. Vì vậy chênh lệch recall (68,2% so với 50,0%) không chứng tỏ WebScanner tốt hơn ZAP nói chung.
- Precision 100% của WebScanner không có nghĩa không bao giờ báo sai: ground truth đã chứa sẵn những mục mà công cụ từng báo và được kiểm tay (xem `xem_tay_fp_dvwa.md`).
- Cả hai bỏ sót CSRF ở `csrf/` (trang dùng form GET; ZAP báo thiếu mã CSRF ở bảy trang khác nhưng không báo ở trang này; nhóm chưa xác minh lý do) và hai bên đều không có XSS DOM theo quy tắc cố định.
- WebScanner bỏ sót listing `/dvwa/` và `/hackable/`, XSS DOM, command injection, file inclusion, CSRF, và tiêu đề Permissions-Policy: bảy FN, trong đó năm mục nằm ngoài phạm vi thiết kế và hai listing là sót thật. ZAP chạy trọn vẹn vẫn bỏ sót `/config/`, `/external/`, `/hackable/` (ba listing), hai tệp bị lộ (`phpinfo.php`, `config.inc.php.bak`) và robots.txt.

## 4. Juice Shop
Ground truth nhỏ `ground_truth_juiceshop.json`: 8 mục chính + 4 mục bổ sung, lập từ `challenges.yml` của chính image đang chạy (118 thử thách) và kiểm bằng curl trước khi chạy hai công cụ. XSS (cần trình duyệt) nằm ngoài ground truth. **Ground truth này nhỏ nên chỉ dùng để mô tả, không dùng để kết luận mạnh.**
| Chỉ số | WebScanner (3 lần giống nhau) | OWASP ZAP (trọn vẹn, 100%) | ZAP lần một phần (35%) |
|---|---|---|---|
| Trang/URL duyệt được | 61 trang | 95 URL | 95 URL |
| Yêu cầu HTTP | 198 | 4.720 (tổng thông điệp của ZAP, gồm spider và active) | 2.058 |
| Thời gian | khoảng 3 giây | 1.111 giây (18,5 phút) | 647 giây (bị cắt) |
| Phát hiện sau gộp trùng | 5 | 74 | 72 |
| TP / FN (8 mục chính) | 2 / 6 | 0 / 8 | 0 / 8 |
| TP bổ sung | 3 | 1 | 1 |
| Precision, mọi phát hiện / chỉ lớp có trong ground truth | 100% (5/5) / 100% (5/5) | 1,4% (1/74) / 100% (1/1) | 1,4% (1/72) / 100% (1/1) |
| Recall | 25,0% | 0,0% | 0,0% |
WebScanner phát hiện SQLi ở `/rest/products/search?q=` và listing `/ftp`, bỏ sót listing `/support/logs`, `/encryptionkeys`, ba tệp lộ (`/metrics`, `/ftp/acquisitions.md`, `/encryptionkeys/premium.key`) và SQLi đăng nhập (POST JSON). ZAP chạy trọn vẹn chỉ báo thiếu CSP là phát hiện khớp ground truth; 73 phát hiện còn lại là "Cross-Domain Misconfiguration" (CORS `Access-Control-Allow-Origin: *`, có thật theo curl; 71 cặp) và "User Agent Fuzzer" (2), đều nằm ngoài ground truth. ZAP thấy cả thư mục `/ftp` và các tệp trong đó khi spider nhưng không có cảnh báo SQLi hay listing nào. Kết quả chạy trọn vẹn **giống lần chạy 35%**: chạy hết không làm ZAP phát hiện thêm mục nào trong ground truth Juice Shop. Nhóm không biết chắc nguyên nhân; có thể do ZAP không bật AJAX spider nên không đi tới các API của ứng dụng đơn trang, và luật Directory Browsing của ZAP không nhận ra dạng listing của Juice Shop. **So sánh ở Juice Shop vẫn chỉ mang tính mô tả**: không bật AJAX spider, ground truth chỉ 8 mục, và đây là cấu hình mặc định chứ không phải cấu hình tốt nhất của ZAP cho ứng dụng đơn trang.

## 5. Hạn chế
- Ground truth DVWA do nhóm lập sau khi đã quét thử (thiên lệch có lợi cho WebScanner); mục `bo_sung` không làm tăng recall nhưng làm tăng precision của công cụ đã báo chúng.
- Ground truth Juice Shop chỉ 8 mục chính, không có XSS.
- Chỉ một lần chạy cho ZAP (đã chạy trọn vẹn); ba lần của WebScanner cho kết quả giống hệt nên không ước lượng được độ dao động thật.
- ZAP dùng chính sách mặc định, không AJAX spider, không có ngữ cảnh đăng nhập tự động; cấu hình khác có thể cho kết quả khác. Chạy trọn vẹn mất khoảng 2 giờ (DVWA) và 18 phút (Juice Shop) trên máy của nhóm.
- Quy tắc khớp theo (lớp, đường dẫn, tham số) phạt các cảnh báo không có tham số hoặc gọi tên lớp khác (đã nêu ở mục 3.2); bước gộp trùng theo (lớp, đường dẫn, tham số) gộp các cảnh báo thông tin khác tên nhưng cùng vị trí, nên số "other" của ZAP là số cặp (đường dẫn, tham số).
- Xem tay lớp "other" của ZAP chỉ kiểm mẫu (header Server, thông tin trên URL); phần còn lại dựa vào bằng chứng ZAP. Một phát hiện XSS DOM ở `xss_r` chưa xác minh được.
- Số yêu cầu của ZAP là "tổng thông điệp ZAP đã gửi và nhận" (gồm spider), không so trực tiếp được với số yêu cầu đếm bởi HttpClient của WebScanner.
- Tiến độ theo luật của ZAP trên DVWA lấy từ script ngoài đọc API (xem mục 1), không phải từ script chính.

## 6. Sự cố và điều chưa làm được
- Tuần 9: lần chạy ZAP DVWA đầu (giới hạn 60 phút) bị hủy ở 30%, lần hai dừng tay ở 60% vì hết thời gian. Đã khắc phục ở tuần 10 bằng lần chạy trọn vẹn (mục 1).
- Script ghi nhầm cờ cắt và không lưu số request ở lần tuần 9; đã sửa. Lần chạy trọn vẹn có đủ `so_request_zap`, `active_tien_do_phan_tram`.
- Script ghi tiến độ theo luật có lỗi định dạng ở lần DVWA (đã sửa trước lần Juice Shop); thay bằng script ngoài đọc API.
- Mật khẩu `admin` của DVWA bị Active Scan của ZAP đổi qua `csrf/` (xem mục 1); đã chạy lại `setup_dvwa.py`.
- Chưa chạy DVWA Medium (tùy chọn trong kế hoạch).
- Bộ ba lần chạy WebScanner trên Juice Shop được thực hiện ở tuần 9, khi lần chạy ZAP một phần đang quét DVWA (hai container khác nhau); không chạy lại vì kết quả của WebScanner giống hệt ở cả ba lần.

## 7. Lặp lại
Xem mục 6 của `KE_HOACH_THUC_NGHIEM.md`. Lệnh bổ sung: `python -X utf8 experiments/cham_diem.py --ket-qua ... --json ... --md ...` (thêm `--ground-truth experiments/ground_truth_juiceshop.json` cho Juice Shop), `python -X utf8 experiments/tong_hop.py --muc-tieu dvwa`, `python -X utf8 experiments/ve_bieu_do.py --scanner ... --zap ... --ra ...` (cần `pip install matplotlib`).
Tệp kết quả: `scanner_{dvwa,juiceshop}_lan{1,2,3}.json` (+ `_diem.json/.md`), `zap_{dvwa,juiceshop}_raw.json` (cảnh báo thô), `zap_{dvwa,juiceshop}.json` (định dạng chung), `zap_*_diem.json/.md`, `xem_tay_fp_dvwa.md`, `bieu_do_dvwa_theo_lop.png`.
Tệp thêm ở tuần 10: `zap_{dvwa,juiceshop}_raw_tam.json` (cảnh báo lưu tạm), `zap_*_chay.log` (nhật ký chạy), `zap_*_tiendo.log`, `zap_dvwa_plugin_tiendo.log`, `zap_*_plugin_cuoi.json` và `zap_dvwa_thoi_gian_theo_luat.md` (tiến độ và thời gian theo luật), `zap_mot_phan_tuan9/` (kết quả ZAP một phần của tuần 9, chỉ để đối chiếu). Lệnh chạy ZAP ở tuần 10: `chay_zap.py --muc-tieu dvwa --phut-spider 5 --phut-active 360` rồi `--muc-tieu juiceshop --phut-spider 5 --phut-active 240`.
