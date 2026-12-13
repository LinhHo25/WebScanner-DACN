# Điểm của WebScanner-DACN

- Phát hiện sau gộp trùng: 19; đúng: 19; FP ứng viên: 0
- TP: 15, FN: 7, TP bổ sung: 4, TP tùy chọn: 0
- Precision (mọi phát hiện): 100.0%; Precision (chỉ lớp có trong ground truth): 100.0% (19/19)
- Recall: 68.2%; Recall trong phạm vi công cụ: 88.2%

| Lớp | TP | FN | Recall (mục chính) | Phát hiện | Đúng | FP ứng viên |
|---|---|---|---|---|---|---|
| command_injection | 0 | 1 | 0.0% | 0 | 0 | 0 |
| csrf | 0 | 1 | 0.0% | 0 | 0 | 0 |
| directory_listing | 4 | 2 | 66.7% | 4 | 4 | 0 |
| exposed_file | 2 | 0 | 100.0% | 2 | 2 | 0 |
| file_inclusion | 0 | 1 | 0.0% | 0 | 0 | 0 |
| missing_security_header | 4 | 1 | 80.0% | 4 | 4 | 0 |
| robots_txt | 1 | 0 | 100.0% | 1 | 1 | 0 |
| sqli | 2 | 0 | 100.0% | 3 | 3 | 0 |
| xss_dom | 0 | 1 | 0.0% | 0 | 0 | 0 |
| xss_reflected | 1 | 0 | 100.0% | 4 | 4 | 0 |
| xss_stored | 1 | 0 | 100.0% | 1 | 1 | 0 |

| Mục ground truth | Lớp | Đường dẫn | Tham số | Loại | Kết quả |
|---|---|---|---|---|---|
| sqli | sqli | /vulnerabilities/sqli/ | id | chinh | TP |
| sqli_blind | sqli | /vulnerabilities/sqli_blind/ | id | chinh | TP |
| xss_r | xss_reflected | /vulnerabilities/xss_r/ | name | chinh | TP |
| xss_s | xss_stored | /vulnerabilities/xss_s/ | txtName, mtxMessage | chinh | TP |
| xss_d | xss_dom | /vulnerabilities/xss_d/ | default | chinh | FN |
| exec | command_injection | /vulnerabilities/exec/ | ip | chinh | FN |
| fi | file_inclusion | /vulnerabilities/fi/ | page | chinh | FN |
| csrf | csrf | /vulnerabilities/csrf/ |  | chinh | FN |
| phpinfo | exposed_file | /phpinfo.php |  | chinh | TP |
| config_bak | exposed_file | /config/config.inc.php.bak |  | chinh | TP |
| robots | robots_txt | /robots.txt |  | chinh | TP |
| listingconfig | directory_listing | /config/ |  | chinh | TP |
| listingdocs | directory_listing | /docs/ |  | chinh | TP |
| listingexternal | directory_listing | /external/ |  | chinh | TP |
| listingvulnerabilities | directory_listing | /vulnerabilities/ |  | chinh | TP |
| listingdvwa | directory_listing | /dvwa/ |  | chinh | FN |
| listinghackable | directory_listing | /hackable/ |  | chinh | FN |
| hdr_content-security-policy | missing_security_header | * | Content-Security-Policy | chinh | TP |
| hdr_x-frame-options | missing_security_header | * | X-Frame-Options | chinh | TP |
| hdr_x-content-type-options | missing_security_header | * | X-Content-Type-Options | chinh | TP |
| hdr_referrer-policy | missing_security_header | * | Referrer-Policy | chinh | TP |
| hdr_permissions-policy | missing_security_header | * | Permissions-Policy | chinh | FN |
| x_csp_include | xss_reflected | /vulnerabilities/csp/ | include | bo_sung | TP_bo_sung |
| x_brute_sqli | sqli | /vulnerabilities/brute/ | username | bo_sung | TP_bo_sung |
| x_brute_xss | xss_reflected | /vulnerabilities/brute/ | username | bo_sung | TP_bo_sung |
| x_sqli_xss | xss_reflected | /vulnerabilities/sqli/ | id | bo_sung | TP_bo_sung |
