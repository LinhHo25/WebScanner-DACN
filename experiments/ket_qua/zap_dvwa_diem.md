# Điểm của OWASP ZAP

- Phát hiện sau gộp trùng: 64; đúng: 8; FP ứng viên: 56
- TP: 5, FN: 17, TP bổ sung: 3, TP tùy chọn: 0
- Precision: 12.5%; Recall: 22.7%; Recall trong phạm vi công cụ: 23.5%

| Lớp | Recall (mục chính) |
|---|---|
| command_injection | 0.0% |
| csrf | 0.0% |
| directory_listing | 0.0% |
| exposed_file | 0.0% |
| file_inclusion | 100.0% |
| missing_security_header | 60.0% |
| robots_txt | 0.0% |
| sqli | 0.0% |
| xss_dom | 0.0% |
| xss_reflected | 100.0% |
| xss_stored | 0.0% |

| Mục ground truth | Lớp | Đường dẫn | Tham số | Loại | Kết quả |
|---|---|---|---|---|---|
| sqli | sqli | /vulnerabilities/sqli/ | id | chinh | FN |
| sqli_blind | sqli | /vulnerabilities/sqli_blind/ | id | chinh | FN |
| xss_r | xss_reflected | /vulnerabilities/xss_r/ | name | chinh | TP |
| xss_s | xss_stored | /vulnerabilities/xss_s/ | txtName, mtxMessage | chinh | FN |
| xss_d | xss_dom | /vulnerabilities/xss_d/ | default | chinh | FN |
| exec | command_injection | /vulnerabilities/exec/ | ip | chinh | FN |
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
| x_brute_xss | xss_reflected | /vulnerabilities/brute/ | username | bo_sung | TP_bo_sung |
| x_sqli_xss | xss_reflected | /vulnerabilities/sqli/ | id | bo_sung | TP_bo_sung |

## FP ứng viên (cần xem tay)

| Lớp | Đường dẫn | Tham số | Tên gốc |
|---|---|---|---|
| other | /dvwa/css/main.css |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /sitemap.xml |  | In Page Banner Information Leak |
| csrf | /vulnerabilities/weak_id |  | Absence of Anti-CSRF Tokens |
| csrf | /vulnerabilities/exec |  | Absence of Anti-CSRF Tokens |
| other | /vulnerabilities/weak_id |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/exec |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| csrf | /vulnerabilities/xss_s |  | Absence of Anti-CSRF Tokens |
| other | /vulnerabilities/xss_s |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /instructions.php |  | Information Disclosure - Debug Error Messages |
| other | /favicon.ico |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/captcha | https://www.google.com/recaptcha/api.js | Cross-Domain JavaScript Source File Inclusion |
| other | /vulnerabilities/csrf |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/sqli_blind |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| csrf | /vulnerabilities/captcha |  | Absence of Anti-CSRF Tokens |
| csrf | /vulnerabilities/javascript |  | Absence of Anti-CSRF Tokens |
| other | /vulnerabilities/captcha |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csp | Content-Security-Policy | CSP: Failure to Define Directive with No Fallback |
| other | /about.php |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/fi |  | Private IP Disclosure |
| other | /vulnerabilities/brute |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| csrf | /vulnerabilities/csp |  | Absence of Anti-CSRF Tokens |
| other | /vulnerabilities/xss_d |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/images/logo.png |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /robots.txt |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/sqli |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /phpinfo.php |  | Private IP Disclosure |
| other | /vulnerabilities/xss_r |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csp |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | / |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| csrf | /vulnerabilities/upload |  | Absence of Anti-CSRF Tokens |
| other | /dvwa/js/add_event_listeners.js |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/upload |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/js/dvwapage.js |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csp | include | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/upload | MAX_FILE_SIZE | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/upload | Upload | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csp/zap |  | In Page Banner Information Leak |
| insecure_cookie | /vulnerabilities/weak_id | dvwaSession | Cookie No HttpOnly Flag |
| other | /vulnerabilities/sqli | Submit | User Controllable HTML Element Attribute (Potential XSS) |
| other | /dtd/xhtml1-transitional.dtd |  | In Page Banner Information Leak |
| other | /vulnerabilities/csrf | password_conf | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/csrf | password_new | Information Disclosure - Sensitive Information in URL |
| other | /docs/dvwa_v1.3.pdf |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/javascript |  | Information Disclosure - Suspicious Comments |
| other | /vulnerabilities/csrf | Change | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/xss_s | btnSign | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/brute | Login | Authentication Request Identified |
| other | /vulnerabilities/exec | Submit | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/brute | password | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/brute | username | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/captcha | Change | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/xss_s | btnClear | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/javascript | phrase | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/javascript | send | User Controllable HTML Element Attribute (Potential XSS) |
| xss_reflected | /vulnerabilities/xss_s | txtName | Cross Site Scripting (Reflected) |
| xss_reflected | /vulnerabilities/xss_s | mtxMessage | Cross Site Scripting (Reflected) |
