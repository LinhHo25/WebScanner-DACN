# Đánh giá tiến độ cuối tuần 8 (06/12/2026)

Đề tài: Xây dựng và thử nghiệm chương trình dò quét lỗ hổng của Website. Nhóm: Trương Nhật Đăng (crawler, plugin chèn mã, báo cáo), Hồ Ngọc Linh (plugin cấu hình, Web UI, lab).
Tài liệu này ước lượng trung thực; tỉ lệ phần trăm là đánh giá của nhóm, không phải số đo tự động.

## 1. Tỉ lệ hoàn thành theo thành phần

| Thành phần | Trọng số | Hoàn thành | Căn cứ |
|---|---|---|---|
| Lõi quét: crawler, engine, HttpClient, phạm vi lab, `--exclude`, `--seed-url`, `--js-discovery` | 15% | 90% | Chạy ổn trên mini lab, DVWA, Juice Shop. Chưa chạy JavaScript, chưa tự đăng nhập |
| Plugin `sqli`, `xss` | 20% (nửa) | 80% | Phát hiện SQLi (lỗi và đúng/sai), XSS phản chiếu/lưu trữ trên DVWA Low và Medium. Chưa có time-based/UNION, XSS DOM |
| Plugin `headers`, `exposed_files` | 20% (nửa) | 90% | Tuần 8 sửa bỏ sót `/external/`, thêm dò bản sao lưu. Header findings còn lặp theo từng trang |
| CLI và lưu SQLite | 10% | 95% | `scan/history/show/report/checks`, lưu cấu hình, tự nâng cấp CSDL |
| Web UI | 10% | 90% | Quét, tiến trình, kết quả, lịch sử, báo cáo; tuần 8 thêm URL xuất phát, dò JS, mẫu DVWA, tổng hợp theo loại. Chưa có đăng nhập/phân quyền |
| Báo cáo HTML/PDF | 5% | 90% | Có test chống XSS trong bằng chứng, PDF tiếng Việt |
| Lab và thử nghiệm trên DVWA/Juice Shop | 5% | 85% | Đã có ma trận DVWA Low/Medium, Juice Shop; kết quả ghi ở `docs/ket_qua_lab/` |
| Thực nghiệm so sánh với OWASP ZAP | 15% | 25% | Có kế hoạch, ground truth DVWA Low, script chạy/chấm điểm, một lần chạy thử ZAP; **chưa có số liệu chính thức** |
| Quyển báo cáo đồ án | 20% | 60% | Chương 1 xong bản nháp, Chương 2 xong, Chương 3 còn thiếu kết quả so sánh (mục 3.6), Chương 4 chưa viết |

**Tổng: khoảng 74%** (phần sản phẩm phần mềm khoảng 89% theo trọng số trên, nhưng thực nghiệm và quyển báo cáo kéo xuống). Không tính cao hơn vì hai phần còn nhiều việc nhất là phần phụ thuộc tuần 9-10.

Kiểm thử: toàn bộ test tự động đạt (con số cụ thể ở cuối tài liệu). Mọi thành phần phần mềm có test; Web UI, plugin và CLI được kiểm bằng máy chủ cục bộ, không cần Docker.

## 2. Ai làm gì

Toàn bộ commit hiện nằm trên một tài khoản Git nên lịch sử không phản ánh phân công; bảng dưới theo phân công trong kế hoạch (xem README, mục Cấu trúc).

| Mô-đun | Người phụ trách | Việc đã làm đến tuần 8 |
|---|---|---|
| Crawler, engine, HttpClient, `--js-discovery`, `--seed-url` | Đăng | Tuần 8: `--js-discovery` (Juice Shop tự tìm `/rest/products/search?q=`), kết quả Juice Shop và DVWA Medium |
| Plugin `sqli`, `xss` | Đăng | Đã xong từ tuần 6, sửa SQLi mù khi chạy lab (tuần 7) |
| Báo cáo HTML/PDF | Đăng | Tuần 7 |
| Plugin `headers`, `exposed_files` | Linh | Tuần 8: sửa `/external/`, mở rộng danh sách thư mục (28 -> 57), dò bản sao lưu `.bak`, `~`, kèm test |
| Web UI (Flask) | Linh | Tuần 8: ô URL xuất phát, tùy chọn dò JS, nút mẫu DVWA (JS tĩnh, không inline), tổng hợp và lọc theo loại, test |
| Lab Docker, `setup_dvwa.py`, demo | Linh (lab), cả nhóm (demo) | Tuần 8: kịch bản demo đầy đủ, `scripts/kiem_tra_truoc_demo.py` |
| Thực nghiệm (`experiments/`) | Cả nhóm | Tuần 8: khung chạy, ground truth DVWA, chấm điểm, ZAP. Số liệu so sánh là việc của tuần 9 |
| Báo cáo đồ án | Cả nhóm | Tuần 8: cập nhật Chương 2 (lý do chọn DVWA/Juice Shop), Chương 3 (JS discovery, Medium, `/external/`, phương pháp 3.6) |

## 3. Việc còn lại

Tuần 9:
1. Chạy đầy đủ thực nghiệm: WebScanner và OWASP ZAP trên DVWA Low và Juice Shop (`experiments/KE_HOACH_THUC_NGHIEM.md`); lập ground truth cho Juice Shop; chạy lặp nếu còn thời gian.
2. Xem tay các FP ứng viên, bổ sung ground truth nếu phát hiện lỗ hổng thật, chấm lại cho cả hai công cụ.
3. Viết kết quả mục 3.6 (bảng so sánh, nhận xét điểm mạnh/yếu) và cập nhật Chương 3.
4. Sửa theo góp ý của GVHD sau buổi kiểm tra tiến độ (nếu có); bắt đầu Chương 4.

Tuần 10:
1. Hoàn thiện Chương 4 (kết luận, hạn chế, hướng phát triển), rà soát toàn bộ báo cáo, số trang, trích dẫn, danh mục viết tắt.
2. Cân nhắc cải tiến nhỏ nếu thực nghiệm lộ vấn đề: gộp cảnh báo header lặp theo origin, xác minh SQLi `brute/` ở DVWA Medium.
3. Dọn kho mã, cập nhật README và slide bảo vệ.

Rủi ro: thời gian chạy Active Scan của ZAP lâu (mức chục phút mỗi mục tiêu); ground truth của Juice Shop chưa có; Chương 3 đã sát giới hạn số trang nên số liệu mới phải được viết gọn hoặc chuyển bảng chi tiết xuống phụ lục.

Kết quả kiểm thử cuối tuần 8: 145 test tự động, tất cả đạt (`python -X utf8 -m pytest -q`).
