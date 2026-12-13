# Điểm của OWASP ZAP

- Phát hiện sau gộp trùng: 74; đúng: 1; FP ứng viên: 73
- TP: 0, FN: 8, TP bổ sung: 1, TP tùy chọn: 0
- Precision (mọi phát hiện): 1.4%; Precision (chỉ lớp có trong ground truth): 100.0% (1/1)
- Recall: 0.0%; Recall trong phạm vi công cụ: 0.0%

| Lớp | TP | FN | Recall (mục chính) | Phát hiện | Đúng | FP ứng viên |
|---|---|---|---|---|---|---|
| directory_listing | 0 | 3 | 0.0% | 0 | 0 | 0 |
| exposed_file | 0 | 3 | 0.0% | 0 | 0 | 0 |
| missing_security_header | 0 | 0 | n/a | 1 | 1 | 0 |
| other | 0 | 0 | n/a | 73 | 0 | 73 |
| sqli | 0 | 2 | 0.0% | 0 | 0 | 0 |

| Mục ground truth | Lớp | Đường dẫn | Tham số | Loại | Kết quả |
|---|---|---|---|---|---|
| sqli_search | sqli | /rest/products/search | q | chinh | FN |
| sqli_login | sqli | /rest/user/login | email | chinh | FN |
| listing_ftp | directory_listing | /ftp |  | chinh | FN |
| listing_support_logs | directory_listing | /support/logs |  | chinh | FN |
| listing_encryptionkeys | directory_listing | /encryptionkeys |  | chinh | FN |
| metrics | exposed_file | /metrics |  | chinh | FN |
| ftp_acquisitions | exposed_file | /ftp/acquisitions.md |  | chinh | FN |
| premium_key | exposed_file | /encryptionkeys/premium.key |  | chinh | FN |
| hdr_content-security-policy | missing_security_header | * | Content-Security-Policy | bo_sung | TP_bo_sung |

## FP ứng viên (cần xem tay)

| Lớp | Đường dẫn | Tham số | Tên gốc |
|---|---|---|---|
| other | /robots.txt |  | Cross-Domain Misconfiguration |
| other | /assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /scripts.js |  | Cross-Domain Misconfiguration |
| other | /polyfills.js |  | Cross-Domain Misconfiguration |
| other | /styles.css |  | Cross-Domain Misconfiguration |
| other | / |  | Cross-Domain Misconfiguration |
| other | /sitemap.xml |  | Cross-Domain Misconfiguration |
| other | /main.js |  | Cross-Domain Misconfiguration |
| other | /ftp |  | Cross-Domain Misconfiguration |
| other | /ftp/eastere.gg |  | Cross-Domain Misconfiguration |
| other | /ftp/encrypt.pyc |  | Cross-Domain Misconfiguration |
| other | /ftp/suspicious_errors.yml |  | Cross-Domain Misconfiguration |
| other | /ftp/package.json.bak |  | Cross-Domain Misconfiguration |
| other | /ftp/acquisitions.md |  | Cross-Domain Misconfiguration |
| other | /ftp/package-lock.json.bak |  | Cross-Domain Misconfiguration |
| other | /ftp/coupons_2013.md.bak |  | Cross-Domain Misconfiguration |
| other | /ftp/incident-support.kdbx |  | Cross-Domain Misconfiguration |
| other | /ftp/legal.md |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/fileserver.js:52:13 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/styles.css |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/fileserver.js:68:18 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/index.js:328:13 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/layer.js:95:5 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/index.js:365:14 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/index.js:421:3 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/index.js:376:14 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/styles.css |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/index.js:286:9 |  | Cross-Domain Misconfiguration |
| other | /ftp/announcement_encrypted.md |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/index.js:149:39 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/styles.css |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/polyfills.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/polyfills.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/main.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/polyfills.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/scripts.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/scripts.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/assets/public/styles.css |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/index.js:280:10 |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/build/routes/main.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/scripts.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/polyfills.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/scripts.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/assets/public/main.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/polyfills.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/styles.css |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/main.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/scripts.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/express/lib/router/main.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/styles.css |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/assets/public/assets/public/favicon_js.ico |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/rolldown-runtime-kqx1xuj_.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/polyfills.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/main.js |  | Cross-Domain Misconfiguration |
| other | /juice-shop/node_modules/serve-index/scripts.js |  | Cross-Domain Misconfiguration |
| other | /ftp/quarantine/juicy_malware_linux_amd_64.url |  | Cross-Domain Misconfiguration |
| other | /ftp/quarantine/juicy_malware_macos_64.url |  | Cross-Domain Misconfiguration |
| other | /ftp/quarantine/juicy_malware_windows_64.exe.url |  | Cross-Domain Misconfiguration |
| other | /ftp/quarantine/juicy_malware_linux_arm_64.url |  | Cross-Domain Misconfiguration |
| other | /ftp/quarantine |  | Cross-Domain Misconfiguration |
| other | /assets | Header User-Agent | User Agent Fuzzer |
| other | /assets/public | Header User-Agent | User Agent Fuzzer |
