# Điểm của OWASP ZAP

- Phát hiện sau gộp trùng: 97; đúng: 26; FP ứng viên: 71
- TP: 11, FN: 11, TP bổ sung: 15, TP tùy chọn: 0
- Precision (mọi phát hiện): 26.8%; Precision (chỉ lớp có trong ground truth): 86.7% (26/30)
- Recall: 50.0%; Recall trong phạm vi công cụ: 52.9%

| Lớp | TP | FN | Recall (mục chính) | Phát hiện | Đúng | FP ứng viên |
|---|---|---|---|---|---|---|
| command_injection | 1 | 0 | 100.0% | 1 | 1 | 0 |
| csrf | 0 | 1 | 0.0% | 7 | 7 | 0 |
| directory_listing | 3 | 3 | 50.0% | 6 | 6 | 0 |
| exposed_file | 0 | 2 | 0.0% | 0 | 0 | 0 |
| file_inclusion | 1 | 0 | 100.0% | 1 | 1 | 0 |
| insecure_cookie | 0 | 0 | n/a | 1 | 1 | 0 |
| missing_security_header | 3 | 2 | 60.0% | 3 | 3 | 0 |
| other | 0 | 0 | n/a | 67 | 0 | 67 |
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
| listingdocs | directory_listing | /docs/ |  | chinh | TP |
| listingexternal | directory_listing | /external/ |  | chinh | FN |
| listingvulnerabilities | directory_listing | /vulnerabilities/ |  | chinh | TP |
| listingdvwa | directory_listing | /dvwa/ |  | chinh | TP |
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
| x_listingdvwa_css | directory_listing | /dvwa/css/ |  | bo_sung | TP_bo_sung |
| x_listingdvwa_images | directory_listing | /dvwa/images/ |  | bo_sung | TP_bo_sung |
| x_listingdvwa_js | directory_listing | /dvwa/js/ |  | bo_sung | TP_bo_sung |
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
| other | /vulnerabilities/brute | Login | Authentication Request Identified |
| other | /vulnerabilities/csrf |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | / |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/js/add_event_listeners.js |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /robots.txt |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/sqli_blind |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_d |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/brute | password | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/brute | username | Information Disclosure - Sensitive Information in URL |
| other | /vulnerabilities/captcha | https://www.google.com/recaptcha/api.js | Cross-Domain JavaScript Source File Inclusion |
| other | /sitemap.xml |  | In Page Banner Information Leak |
| other | /vulnerabilities/brute |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/weak_id |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /instructions.php |  | Information Disclosure - Debug Error Messages |
| other | /vulnerabilities/fi |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/sqli |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/upload |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/exec |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/captcha |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/captcha | Change | User Controllable HTML Element Attribute (Potential XSS) |
| other | /dvwa/css/main.css |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /favicon.ico |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/images/logo.png |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /dvwa/js/dvwapage.js |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_r |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csp/zap |  | In Page Banner Information Leak |
| other | /vulnerabilities/exec | Submit | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csp | Content-Security-Policy | CSP: Failure to Define Directive with No Fallback |
| other | /vulnerabilities/csp |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csrf | password_conf | Information Disclosure - Sensitive Information in URL |
| other | /about.php |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /docs/dvwa_v1.3.pdf |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/xss_s |  | Server Leaks Version Information via "Server" HTTP Response Header Field |
| other | /vulnerabilities/csrf | password_new | Information Disclosure - Sensitive Information in URL |
| other | /dtd/xhtml1-transitional.dtd |  | In Page Banner Information Leak |
| other | /vulnerabilities/sqli | Submit | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/xss_s | btnSign | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csrf | Change | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/upload | MAX_FILE_SIZE | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/upload | Upload | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/xss_s | btnClear | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/csp | include | User Controllable HTML Element Attribute (Potential XSS) |
| other | /phpinfo.php |  | Private IP Disclosure |
| other | /vulnerabilities/javascript |  | Information Disclosure - Suspicious Comments |
| other | /vulnerabilities/javascript | phrase | User Controllable HTML Element Attribute (Potential XSS) |
| other | /vulnerabilities/javascript | send | User Controllable HTML Element Attribute (Potential XSS) |
| xss_reflected | /vulnerabilities/xss_s | txtName | Cross Site Scripting (Reflected) |
| xss_reflected | /vulnerabilities/xss_s | mtxMessage | Cross Site Scripting (Reflected) |
| xss_dom | /vulnerabilities/xss_d |  | Cross Site Scripting (DOM Based) |
| xss_dom | /vulnerabilities/xss_r |  | Cross Site Scripting (DOM Based) |
| other | /vulnerabilities/xss_s | Header User-Agent | User Agent Fuzzer |
| other | /docs | Header User-Agent | User Agent Fuzzer |
| other | /dvwa | Header User-Agent | User Agent Fuzzer |
| other | /dvwa/css | Header User-Agent | User Agent Fuzzer |
| other | /dvwa/images | Header User-Agent | User Agent Fuzzer |
| other | /dvwa/js | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities | Header User-Agent | User Agent Fuzzer |
| other | /phpinfo.php | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/brute | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/captcha | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/csp | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/csrf | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/exec | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/javascript | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/sqli | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/sqli_blind | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/upload | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/weak_id | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/xss_d | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/xss_r | Header User-Agent | User Agent Fuzzer |
| other | /vulnerabilities/fi | Header User-Agent | User Agent Fuzzer |
