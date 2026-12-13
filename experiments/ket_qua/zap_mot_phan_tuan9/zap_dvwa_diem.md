# Điểm của OWASP ZAP

- Phát hiện sau gộp trùng: 70; đúng: 20; FP ứng viên: 50
- TP: 8, FN: 14, TP bổ sung: 12, TP tùy chọn: 0
- Precision (mọi phát hiện): 28.6%; Precision (chỉ lớp có trong ground truth): 83.3% (20/24)
- Recall: 36.4%; Recall trong phạm vi công cụ: 35.3%

| Lớp | TP | FN | Recall (mục chính) | Phát hiện | Đúng | FP ứng viên |
|---|---|---|---|---|---|---|
| command_injection | 1 | 0 | 100.0% | 1 | 1 | 0 |
| csrf | 0 | 1 | 0.0% | 7 | 7 | 0 |
| directory_listing | 0 | 6 | 0.0% | 0 | 0 | 0 |
| exposed_file | 0 | 2 | 0.0% | 0 | 0 | 0 |
| file_inclusion | 1 | 0 | 100.0% | 1 | 1 | 0 |
| insecure_cookie | 0 | 0 | n/a | 1 | 1 | 0 |
| missing_security_header | 3 | 2 | 60.0% | 3 | 3 | 0 |
| other | 0 | 0 | n/a | 46 | 0 | 46 |
| robots_txt | 0 | 1 | 0.0% | 0 | 0 | 0 |
| sqli | 2 | 0 | 100.0% | 3 | 3 | 0 |
| xss_dom | 0 | 1 | 0.0% | 2 | 0 | 2 |
| xss_reflected | 1 | 0 | 100.0% | 6 | 4 | 2 |
| xss_stored | 0 | 1 | 0.0% | 0 | 0 | 0 |

| Mục ground truth | Lớp | Đường dẫn | Tham số | Loại | Kết quả |
|---|---|---|---|---|---|
| sqli | sqli | /vulnerabilities/sqli/ | id | chinh | TP |
| sqli_blind | sqli | /vulnerabilities/sqli_blind/ | id | chinh | TP |
| xss_r | xss_reflected | /vulnerabilities/xss_r/ | name | chinh | TP |
| xss_s | xss_stored | /vulnerabilities/xss_s/ | txtName, mtxMessage | chinh | FN |
| xss_d | xss_dom | /vulnerabilities/xss_d/ | default | chinh | FN |
| exec | command_injection | /vulnerabilities/exec/ | ip | chinh | TP |
| fi | file_inclusion | /vulnerabilities/fi/ | page | chinh | TP |
| csrf | csrf | /vulnerabilities/csrf/ |  | chinh | FN |
| phpinfo | exposed_file | /phpinfo.php |  | chinh | FN |
| config_bak | exposed_file | /config/config.inc.php.bak |  | chinh | FN |
| robots | robots_txt | /robots.txt |  | chinh | FN |
| listingconfig | directory_listing | /config/ |  | chinh | FN |
| listingdocs | directory_listing | /docs/ |  | chinh | FN |
| listingexternal | directory_listing | /external/ |  | chinh | FN |
| listingvulnerabilities | directory_listing | /vulnerabilities/ |  | chinh | FN |
| listingdvwa | directory_listing | /dvwa/ |  | chinh | FN |
| listinghackable | directory_listing | /hackable/ |  | chinh | FN |
| hdr_content-security-policy | missing_security_header | * | Content-Security-Policy | chinh | TP |
| hdr_x-frame-options | missing_security_header | * | X-Frame-Options | chinh | TP |
| hdr_x-content-type-options | missing_security_header | * | X-Content-Type-Options | chinh | TP |
| hdr_referrer-policy | missing_security_header | * | Referrer-Policy | chinh | FN |
| hdr_permissions-policy | missing_security_header | * | Permissions-Policy | chinh | FN |
| x_csp_include | xss_reflected | /vulnerabilities/csp/ | include | bo_sung | TP_bo_sung |
| x_brute_sqli | sqli | /vulnerabilities/brute/ | username | bo_sung | TP_bo_sung |
| x_brute_xss | xss_reflected | /vulnerabilities/brute/ | username | bo_sung | TP_bo_sung |
| x_sqli_xss | xss_reflected | /vulnerabilities/sqli/ | id | bo_sung | TP_bo_sung |
| x_csrf_xss_s | csrf | /vulnerabilities/xss_s/ |  | bo_sung | TP_bo_sung |
| x_csrf_upload | csrf | /vulnerabilities/upload/ |  | bo_sung | TP_bo_sung |
| x_csrf_exec | csrf | /vulnerabilities/exec/ |  | bo_sung | TP_bo_sung |
| x_csrf_weak_id | csrf | /vulnerabilities/weak_id/ |  | bo_sung | TP_bo_sung |
| x_csrf_javascript | csrf | /vulnerabilities/javascript/ |  | bo_sung | TP_bo_sung |
| x_csrf_captcha | csrf | /vulnerabilities/captcha/ |  | bo_sung | TP_bo_sung |
| x_csrf_csp | csrf | /vulnerabilities/csp/ |  | bo_sung | TP_bo_sung |
| x_cookie_dvwasession | insecure_cookie | * | dvwaSession | bo_sung | TP_bo_sung |

## FP ứng viên (cần xem tay)

| Lớp | Đường dẫn | Tham số | Tên gốc |
|---|---|---|---|
| other | /favicon.ico |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/css/main.css |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /sitemap.xml |  | In Page Banner Information Leak |
| other | /vulnerabilities/csrf |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/images/logo.png |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/js/dvwapage.js |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_s |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /robots.txt |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/upload |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/js/add_event_listeners.js |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/sqli |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/sqli_blind |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/exec |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/brute |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/weak_id |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /instructions.php |  | Information Disclosure - Debug Error Messages |
| other | /about.php |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | / |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_d |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/fi |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_r |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/captcha | https://www.google.com/recaptcha/api.js | Cross-Domain JavaScript Source File Inclusion |
| other | /vulnerabilities/csp | Content-Security-Policy | CSP: Failure to Define Directive with No Fallback |
| other | /vulnerabilities/captcha |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csp |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /docs/dvwa_v1.3.pdf |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_s | btnSign | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/javascript |  | Information Disclosure - Suspicious Comments |
| other | /phpinfo.php |  | Private IP Disclosure |
| other | /dtd/xhtml1-transitional.dtd |  | In Page Banner Information Leak |
| other | /vulnerabilities/brute | Login | Authentication Request Identified |
| other | /vulnerabilities/csp/zap |  | In Page Banner Information Leak |
| other | /vulnerabilities/brute | password | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/brute | username | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/exec | Submit | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/xss_s | btnClear | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/upload | MAX_FILE_SIZE | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csrf | password_conf | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/upload | Upload | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csrf | password_new | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/csrf | Change | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/sqli | Submit | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csp | include | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/captcha | Change | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/javascript | phrase | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/javascript | send | User Controllable HTML Element Attribute (Potential XSS) |
| xss_reflected | /vulnerabilities/xss_s | txtName | Cross Site Scripting (Reflected) |
| xss_reflected | /vulnerabilities/xss_s | mtxMessage | Cross Site Scripting (Reflected) |
| xss_dom | /vulnerabilities/xss_d |  | Cross Site Scripting (DOM Based) |
| xss_dom | /vulnerabilities/xss_r |  | Cross Site Scripting (DOM Based) |
