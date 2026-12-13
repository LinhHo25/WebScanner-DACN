# Điểm của WebScanner-DACN

- Phát hiện sau gộp trùng: 5; đúng: 5; FP ứng viên: 0
- TP: 2, FN: 6, TP bổ sung: 3, TP tùy chọn: 0
- Precision (mọi phát hiện): 100.0%; Precision (chỉ lớp có trong ground truth): 100.0% (5/5)
- Recall: 25.0%; Recall trong phạm vi công cụ: 28.6%

| Lớp | TP | FN | Recall (mục chính) | Phát hiện | Đúng | FP ứng viên |
|---|---|---|---|---|---|---|
| directory_listing | 1 | 2 | 33.3% | 1 | 1 | 0 |
| exposed_file | 0 | 3 | 0.0% | 0 | 0 | 0 |
| missing_security_header | 0 | 0 | n/a | 2 | 2 | 0 |
| robots_txt | 0 | 0 | n/a | 1 | 1 | 0 |
| sqli | 1 | 1 | 50.0% | 1 | 1 | 0 |

| Mục ground truth | Lớp | Đường dẫn | Tham số | Loại | Kết quả |
|---|---|---|---|---|---|
| sqli_search | sqli | /rest/products/search | q | chinh | TP |
| sqli_login | sqli | /rest/user/login | email | chinh | FN |
| listing_ftp | directory_listing | /ftp |  | chinh | TP |
| listing_support_logs | directory_listing | /support/logs |  | chinh | FN |
| listing_encryptionkeys | directory_listing | /encryptionkeys |  | chinh | FN |
| metrics | exposed_file | /metrics |  | chinh | FN |
| ftp_acquisitions | exposed_file | /ftp/acquisitions.md |  | chinh | FN |
| premium_key | exposed_file | /encryptionkeys/premium.key |  | chinh | FN |
| robots | robots_txt | /robots.txt |  | bo_sung | TP_bo_sung |
| hdr_content-security-policy | missing_security_header | * | Content-Security-Policy | bo_sung | TP_bo_sung |
| hdr_referrer-policy | missing_security_header | * | Referrer-Policy | bo_sung | TP_bo_sung |
