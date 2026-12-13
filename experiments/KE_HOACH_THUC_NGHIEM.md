# Kế hoạch thực nghiệm: WebScanner-DACN so với OWASP ZAP

Trạng thái (14/12/2026): **đã chạy chính thức; WebScanner chạy trọn vẹn 3 lần trên mỗi mục tiêu và ZAP đã chạy trọn vẹn (Active Scan 100%) trên cả hai mục tiêu ngày 14/12 (DVWA 105 phút, Juice Shop 18,5 phút); kết quả ở `KET_QUA_THUC_NGHIEM.md`.** Lần chạy ZAP một phần của tuần 9 (60% và 35%) được giữ ở `ket_qua/zap_mot_phan_tuan9/` chỉ để đối chiếu. Mục 8 bên dưới là lần chạy thử của tuần 8, giữ lại để tham khảo.

## 1. Mục tiêu
Trả lời hai câu hỏi trên cùng mục tiêu và cùng quy tắc chấm:
1. Công cụ của nhóm phát hiện được bao nhiêu lỗ hổng đã biết (recall) và báo đúng bao nhiêu (precision)?
2. So với một công cụ mã nguồn mở phổ biến (OWASP ZAP), công cụ của nhóm hơn/kém ở lớp lỗ hổng nào, tốn bao nhiêu request và thời gian?

Không đặt mục tiêu "thắng ZAP". ZAP là công cụ trưởng thành với hàng chục luật quét; kết quả mong đợi là ZAP bao phủ rộng hơn, còn công cụ nhóm đủ tốt trên bốn nhóm lỗi mà nó hỗ trợ.

## 2. Mục tiêu quét
| Mục tiêu | Phiên bản | Đăng nhập | Ground truth |
|---|---|---|---|
| DVWA, mức Low | `vulnerables/web-dvwa:latest` (digest ở `docs/ket_qua_lab/README.md`) | admin/password qua `lab/setup_dvwa.py`, cookie `security=low` | `ground_truth_dvwa.json` (84 mục, 22 mục chính) |
| OWASP Juice Shop | `bkimminich/juice-shop:latest` | không `ground_truth_juiceshop.json` (8 mục chính + 4 bổ sung, lập 13/12 từ danh sách thử thách của image và kiểm bằng curl; không có XSS) |
| (tùy chọn) DVWA Medium | như trên | `--level medium` | dùng lại GT, ghi chú mục nào đổi |

Chỉ quét hai lab này (localhost). Cả hai công cụ đều bị giới hạn ở địa chỉ lab.

## 3. Cấu hình cố định
**WebScanner** (`chay_thuc_nghiem.py`, bảng `PROFILES`, không đổi giữa các lần chạy):
- DVWA: độ sâu 3, 80 trang, trễ 0,05 s, 400 request mỗi plugin chủ động, loại trừ `setup\.php|security\.php|logout`, cookie từ `setup_dvwa.py`.
- Juice Shop: độ sâu 3, 80 trang, `--js-discovery`, không cookie.
- Bốn plugin mặc định (`headers`, `sqli`, `xss`, `exposed_files`).

**OWASP ZAP** (`zap/chay_zap.py`): image `ghcr.io/zaproxy/zaproxy:stable` (ghi phiên bản thực trong `meta` của tệp kết quả), chạy daemon + API:
- Spider (tối đa 3 phút) rồi Active Scan (tối đa 15 phút) với chính sách mặc định; không bật AJAX spider.
- DVWA: cookie nạp bằng luật Replacer, loại trừ cùng ba mẫu URL như trên (để hai công cụ chịu cùng ràng buộc).
- Ghi vào `meta`: giới hạn thời gian, tên container, có bị cắt do hết giờ không, số URL ZAP thấy.

## 4. Chỉ số
- **TP, FP (ứng viên), FN** theo quy tắc khớp ở đầu `cham_diem.py` (tóm tắt: cùng lớp + cùng đường dẫn + giao nhau về tham số; header/cookie khớp theo tên, không theo URL; gộp trùng trước khi đếm).
- **Precision** = số phát hiện đúng / số phát hiện sau gộp trùng. **Recall** = TP / (TP + FN) trên các mục "chính".
- **Recall trong phạm vi công cụ**: chỉ tính mục `scanner_scope = true` (lớp mà bốn plugin của nhóm có thể phát hiện). Đây là số công bằng khi nói về chất lượng của chính bốn plugin; số recall toàn bộ dùng khi so bề rộng với ZAP.
- Phụ: số request, thời gian chạy, số trang/URL duyệt được.
- Mọi FP ứng viên phải được xem tay (có thể là lỗ hổng thật chưa nằm trong ground truth). Nếu xác minh là thật, thêm vào `ground_truth_dvwa.json` với `kind="bo_sung"` và chấm lại cho CẢ HAI công cụ.

## 5. Lưu ý công bằng và hạn chế
- **Thiên lệch ground truth**: danh sách do nhóm lập sau khi đã quét thử DVWA nhiều lần, nên có thể thiên về lỗi công cụ của nhóm tìm được. Giảm thiểu: mục chính lấy từ thiết kế công khai của DVWA (các module lỗi) và kiểm tra bằng `curl`; mục ngoài phạm vi công cụ (XSS DOM, command injection, file inclusion, CSRF, `Permissions-Policy`) vẫn nằm trong mẫu số recall toàn bộ. Mục `bo_sung` không làm tăng recall.
- **Directory listing**: Apache bật Indexes toàn cục nên có 63 thư mục có listing (đã duyệt đệ quy). Mục chính chỉ gồm 6 thư mục cấp 1; 57 thư mục con là `bo_sung` để công cụ nào đi sâu hơn không bị tính FP.
- **Lớp "cấu hình toàn máy chủ"** (header, cookie) được gộp theo tên header/cookie vì lặp lại ở mọi URL; nếu không gộp, công cụ cảnh báo lặp theo trang sẽ tạo hàng trăm "phát hiện".
- ZAP chạy trong Docker, thấy mục tiêu qua tên dịch vụ (`http://dvwa/`); so khớp chỉ dùng đường dẫn nên khác host không ảnh hưởng.
- Chính sách mặc định của ZAP, không tinh chỉnh; Nếu ZAP bị cắt do giới hạn thời gian (ghi trong `meta.bi_cat_do_het_gio`) thì kết quả là "một phần"; lần chạy ngày 14/12 không bị cắt.
- ZAP không báo `robots.txt` (không phải lỗ hổng theo định nghĩa của ZAP) nên sẽ là FN ở mục này; ghi chú khi phân tích.
- Thực tế: WebScanner chạy 3 lần (kết quả giống hệt), ZAP 1 lần; lần đầu (tuần 9) chỉ một phần, lần chạy lại ngày 14/12 trọn vẹn.
- Ground truth Juice Shop nhỏ (8 mục chính, không có XSS) nên so sánh ở Juice Shop chỉ mang tính mô tả.

## 6. Cách lặp lại
Yêu cầu: Docker Desktop, `docker compose -f lab/docker-compose.yml up -d`, `pip install -r requirements.txt`, image ZAP (`docker pull ghcr.io/zaproxy/zaproxy:stable`, khoảng 3,5 GB).
```powershell
# 1. WebScanner
python -X utf8 experiments/chay_thuc_nghiem.py --muc-tieu dvwa            # tự cài lại DVWA (CSDL + phiên) rồi quét
python -X utf8 experiments/cham_diem.py --ket-qua experiments/ket_qua/scanner_dvwa.json --md experiments/ket_qua/scanner_dvwa_diem.md

# 2. OWASP ZAP (cài lại DVWA ở bước đầu để cùng trạng thái ban đầu)
python -X utf8 experiments/zap/chay_zap.py --muc-tieu dvwa --phut-spider 3 --phut-active 15
python -X utf8 experiments/zap/chuyen_doi_zap.py experiments/ket_qua/zap_dvwa_raw.json -o experiments/ket_qua/zap_dvwa.json
python -X utf8 experiments/cham_diem.py --ket-qua experiments/ket_qua/zap_dvwa.json --md experiments/ket_qua/zap_dvwa_diem.md
```
Trước mỗi công cụ, `setup_dvwa.py` được gọi bên trong script để guestbook sạch. Chạy hai công cụ **tuần tự, không song song** để không làm nhiễu nhau.
Sau khi xong, dọn `docker rm -f zap-thuc-nghiem` (script tự làm) và đặt lại DVWA về mức Low.

## 7. Tệp trong thư mục
| Tệp | Vai trò |
|---|---|
| `chay_thuc_nghiem.py` | chạy WebScanner với cấu hình cố định, lưu JSON (kết quả gốc + định dạng chung) |
| `chung.py` | chuẩn hóa phát hiện về định dạng chung (lớp, đường dẫn, tham số) |
| `ground_truth_dvwa.json` | danh sách lỗ hổng đã biết của DVWA Low |
| `cham_diem.py` | khớp phát hiện với ground truth, tính TP/FP/FN, precision, recall (quy tắc khớp ghi ở đầu tệp) |
| `zap/chay_zap.py` | chạy ZAP bằng Docker và API, lưu cảnh báo thô |
| `zap/chuyen_doi_zap.py` | chuyển cảnh báo ZAP sang định dạng chung |
| `ground_truth_juiceshop.json` | ground truth nhỏ của Juice Shop |
| `tong_hop.py`, `ve_bieu_do.py` | bảng tổng hợp và biểu đồ theo lớp |
| `KET_QUA_THUC_NGHIEM.md` | kết quả, phân tích, hạn chế |
| `ket_qua/` | kết quả thô và điểm của tuần 9 (kèm `xem_tay_fp_dvwa.md`) |

## 8. Lần chạy thử quy trình (tuần 8, 06/12/2026) - KHÔNG phải kết quả so sánh
Mục đích: kiểm tra từng bước chạy được từ đầu đến cuối. Tệp trong `ket_qua/`: `scanner_dvwa*.{json,md}`, `zap_dvwa_raw.json`, `zap_dvwa*.{json,md}`.
- WebScanner trên DVWA Low: chạy trọn vẹn (26 trang, 478 yêu cầu, khoảng 76 giây); chấm điểm chạy được.
- ZAP 2.17.1 (image `stable` kéo về ngày 06/12/2026): spider xong (57 URL), nhưng **Active Scan bị cắt ở 26% sau 8 phút** do giới hạn thời gian của lần thử (`meta.bi_cat_do_het_gio.active = true`). Vì vậy số liệu của ZAP trong tệp này là kết quả một phần, **không được dùng để so sánh hay đưa vào báo cáo**. Lần chạy chính thức dùng `--phut-active 15` trở lên (hoặc không giới hạn) và phải để Active Scan chạy xong.
- Vấn đề phương pháp phát hiện khi chạy thử, cần quyết ở tuần 9: ZAP sinh nhiều cảnh báo mức Informational/Low không thuộc lớp nào trong ground truth (lộ phiên bản máy chủ, dấu thời gian, bình luận đáng ngờ...); các cảnh báo này rơi vào "lớp other" và bị tính là FP ứng viên làm precision của ZAP thấp giả tạo. Đề xuất: báo thêm precision "chỉ tính các lớp có trong ground truth" cho cả hai công cụ, và nêu rõ cả hai con số.
- ZAP không thấy `/vulnerabilities/csrf/` trong lần chạy thử: **đã kiểm tra ngày 13/12**: ZAP có thấy trang này (có cảnh báo khác ở đúng URL) và phiên đã đăng nhập; chỉ là không báo "thiếu mã chống CSRF" ở trang này (trang dùng form GET, ZAP báo ở bảy trang khác). Không cần sửa cấu hình.

## 9. Thay đổi phương pháp ở tuần 9
- Đã chốt: báo hai precision (mọi phát hiện; chỉ lớp có trong ground truth) cho cả hai công cụ, cài trong `cham_diem.py` (có kiểm thử), thêm bảng theo lớp.
- Ground truth DVWA thêm 8 mục `bo_sung` sau khi xem tay FP của ZAP (7 trang thiếu mã CSRF, cookie `dvwaSession`), ghi trong `nhat_ky_thay_doi`; chấm lại cả hai công cụ.
- Giới hạn ZAP thực tế: tuần 9 DVWA dừng tay ở 60% (khoảng 89 phút) và Juice Shop bị cắt ở 35% (10 phút), nên kết quả là một phần. Ngày 14/12 chạy lại trọn vẹn với giới hạn 360 phút (DVWA) và 240 phút (Juice Shop), cả hai xong 100%; chính sách vẫn là mặc định.
