# Mini lab (thay thế tạm cho DVWA/Juice Shop khi chưa có Docker)

`lab/mini_lab.py` là một ứng dụng web **cố tình có lỗ hổng**, chỉ dùng thư viện chuẩn của Python
(`http.server`, `sqlite3` trong bộ nhớ). Nó chỉ lắng nghe `127.0.0.1` và in cảnh báo khi khởi động.

> **Cảnh báo:** không mở lab ra mạng, không đưa lên Internet, không dùng code của lab làm mẫu.
> Mọi "bí mật" trong lab (`.env`, `.git`) đều là dữ liệu giả.

## Chạy lab

```powershell
python -X utf8 lab/mini_lab.py            # cổng mặc định 8000
python -X utf8 lab/mini_lab.py --port 8123
python -X utf8 lab/mini_lab.py --soft404  # đường dẫn không tồn tại trả HTTP 200 (thử xử lý soft 404)
```

## Quét lab

Mở terminal khác:

```powershell
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --no-save
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --checks sqli,xss --format json -o ketqua.json
python -X utf8 -m scanner scan http://127.0.0.1:8000/ --max-requests 100
```

Dừng lab bằng Ctrl+C. Nên khởi động lại lab trước mỗi lần quét để sổ khách trở về trạng thái ban đầu
(plugin XSS lưu trữ và SQLi có gửi dữ liệu thử vào form sổ khách).

## Các trang của lab và kết quả mong đợi

| Đường dẫn | Mô tả | Mong đợi |
|---|---|---|
| `/search?q=` | tìm sản phẩm, nối chuỗi vào SQL, hiện lỗi sqlite | `sql-injection` (dựa trên lỗi), HIGH |
| `/item?id=` | id số, nối chuỗi vào SQL, ẩn lỗi | `sql-injection` (đúng/sai), HIGH |
| `/safe?id=` | truy vấn tham số hóa | không có phát hiện (đối chứng) |
| `/xss?q=` | phản chiếu không mã hóa | `xss-reflected`, MEDIUM |
| `/echo?msg=` | phản chiếu có `html.escape` | không có phát hiện (đối chứng) |
| `/guestbook` | sổ khách lưu và xuất không mã hóa | `xss-stored`, HIGH |
| `/.git/HEAD`, `/.git/config`, `/.env` | file lộ (nội dung giả) | `exposed-file`, HIGH |
| `/files/` | trang "Index of /files/" | `directory-listing`, MEDIUM |
| `/robots.txt` | Disallow `/admin/`, `/backup/`, `/private/` | `robots-txt`, INFO |
| mọi trang | không có header bảo mật | `missing-security-header` |

Các test tự động (`tests/test_active_checks.py`) dùng đúng `lab/mini_lab.py` trong một thread
với cổng ngẫu nhiên, nên không cần chạy lab thủ công khi chạy `pytest`.

Lab chỉ kiểm chứng logic của plugin; nó **không thay thế** việc thử trên DVWA và Juice Shop
(dự kiến tuần 7 sau khi cài Docker, xem `HUONG_DAN_LAB.md`).
