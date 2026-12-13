# ZAP Active Scan trên DVWA: thời gian theo luật (14/12/2026)

Nguồn: `zap_dvwa_plugin_cuoi.json` (ảnh chụp `ascan/view/scanProgress` lấy bằng một script đọc API cứ 45 giây một lần, bản cuối là khoảng 45 giây trước khi quét xong; lúc đó 47 luật 'Complete', 'User Agent Fuzzer' ở 99%, bốn luật còn 'Pending' (không có đầu vào phù hợp, chạy xong ngay sau đó), Log4Shell bị bỏ qua vì không có dịch vụ OAST).
Số request và số cảnh báo là của từng luật; tổng thời gian cộng dồn các luật là khoảng 104 phút, gần bằng thời gian Active Scan thật (104,6 phút) vì luật chạy lần lượt, không song song.

Nhận xét: không có luật nào bị treo. Thời gian dồn vào các luật nặng: DOM XSS (chạy trình duyệt, 15,9 phút), các luật dựa trên thời gian (đợi máy chủ ngủ nhiều giây mỗi yêu cầu), và `vulnerabilities/brute/` của DVWA tự chèn độ trễ khi đăng nhập sai. Nhóm không tăng số luồng (đã là 48 luồng mỗi máy chủ theo mặc định của ZAP trong image này) và không tắt luật nào.

| Luật | Trạng thái | Thời gian (phút) | Request | Cảnh báo |
|---|---|---|---|---|
| Cross Site Scripting (DOM Based) | Complete | 15,9 | 2133 | 6 |
| Remote OS Command Injection (Time Based) | Complete | 11,8 | 738 | 0 |
| SQL Injection | Complete | 8,1 | 488 | 3 |
| SQL Injection - MySQL (Time Based) | Complete | 6,5 | 163 | 0 |
| Server Side Template Injection (Blind) | Complete | 6,4 | 530 | 0 |
| SQL Injection - MsSQL (Time Based) | Complete | 5,9 | 443 | 0 |
| Remote OS Command Injection | Complete | 5,6 | 629 | 1 |
| SQL Injection - Hypersonic SQL (Time Based) | Complete | 5,4 | 391 | 0 |
| Path Traversal | Complete | 4,9 | 503 | 1 |
| Server Side Template Injection | Complete | 4,1 | 476 | 0 |
| External Redirect | Complete | 3,2 | 298 | 0 |
| User Agent Fuzzer | 99% | 2,8 | 711 | 230 |
| Remote File Inclusion | Complete | 2,8 | 320 | 0 |
| SQL Injection - PostgreSQL (Time Based) | Complete | 2,7 | 211 | 0 |
| SQL Injection - Oracle (Time Based) | Complete | 2,7 | 217 | 0 |
| Server Side Code Injection | Complete | 2,2 | 272 | 0 |
| CRLF Injection | Complete | 2,2 | 238 | 0 |
| Cross Site Scripting (Reflected) | Complete | 1,9 | 154 | 6 |
| Parameter Tampering | Complete | 1,9 | 226 | 0 |
| Format String Error | Complete | 1,3 | 82 | 0 |
| Server Side Include | Complete | 1,1 | 136 | 0 |
| XSLT Injection | Complete | 1,1 | 171 | 0 |
| Remote Code Execution - Shell Shock | Complete | 0,8 | 77 | 0 |
| XPath Injection | Complete | 0,8 | 96 | 0 |
| Cross Site Scripting (Persistent) - Prime | Complete | 0,5 | 34 | 0 |
| Spring4Shell | Complete | 0,3 | 130 | 0 |
| Buffer Overflow | Complete | 0,3 | 34 | 0 |
| Directory Browsing | Complete | 0,3 | 65 | 6 |
| Cross Site Scripting (Persistent) - Spider | Complete | 0,3 | 65 | 0 |
| Remote Code Execution - CVE-2012-1823 | Complete | 0,0 | 130 | 0 |
| Source Code Disclosure - CVE-2012-1823 | Complete | 0,0 | 55 | 0 |
| Log4Shell | Skipped, no Active Scan OAST service is selected, | 0,0 | 0 | 0 |
| Hidden File Finder | Complete | 0,0 | 52 | 0 |
| GET for POST | Complete | 0,0 | 8 | 8 |
| Exponential Entity Expansion (Billion Laughs Attack) | Complete | 0,0 | 0 | 0 |
| Cross Site Scripting (Persistent) | Complete | 0,0 | 0 | 0 |
| ,htaccess Information Leak | Complete | 0,0 | 22 | 0 |
| ,env Information Leak | Complete | 0,0 | 22 | 0 |
| Generic Padding Oracle | Complete | 0,0 | 0 | 0 |
| Trace,axd Information Leak | Complete | 0,0 | 22 | 0 |
| HTTPS Content Available via HTTP | Complete | 0,0 | 0 | 0 |
| XML External Entity Attack | Complete | 0,0 | 0 | 0 |
| HTTP Only Site | Complete | 0,0 | 0 | 1 |
| Cloud Metadata Potentially Exposed | Complete | 0,0 | 13 | 0 |
| Source Code Disclosure - /WEB-INF Folder | Complete | 0,0 | 6 | 0 |
| Remote Code Execution (React2Shell) | Complete | 0,0 | 1 | 0 |
| ELMAH Information Leak | Complete | 0,0 | 1 | 0 |
| Heartbleed OpenSSL Vulnerability | Complete | 0,0 | 0 | 0 |
| Spring Actuator Information Leak | Complete | 0,0 | 2 | 0 |
| Script Active Scan Rules | Pending | 0,0 | 0 | 0 |
| SOAP Action Spoofing | Pending | 0,0 | 0 | 0 |
| SOAP XML Injection | Pending | 0,0 | 0 | 0 |
| Swagger UI Secret & Vulnerability Detector | Pending | 0,0 | 0 | 0 |
