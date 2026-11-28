"""Phát hiện file/thư mục nhạy cảm bị lộ và directory listing (nhóm Misconfiguration).

Mỗi đường dẫn chỉ được báo khi nội dung khớp chữ ký của loại file đó (tránh dương tính giả
do trang "soft 404" trả 200 cho mọi đường dẫn). Chỉ gửi GET, không tải xuống nội dung lớn.
"""

from __future__ import annotations

import difflib
import re
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from ..models import Finding, Page, Severity
from .base import ActiveCheck

EXPOSED_FILE = "exposed-file"
DIRECTORY_LISTING = "directory-listing"
ROBOTS_TXT = "robots-txt"


@dataclass(frozen=True)
class Probe:
    path: str
    severity: Severity
    signature: re.Pattern  # áp lên nội dung (chuỗi latin-1 của byte) để vừa khớp văn bản vừa khớp magic byte
    description: str


def _p(path: str, sev: Severity, sig: str, desc: str) -> Probe:
    return Probe(path, sev, re.compile(sig, re.MULTILINE), desc)


H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
_ENV = r"^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S*"
_SQL = r"(?i)(CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|-- MySQL dump|PostgreSQL database dump)"
_PHP = r"(<\?php|\bdefine\s*\(|\$\w+\s*=)"

PROBES: list[Probe] = [
    _p(".git/HEAD", H, r"\Aref:\s*refs/", "Kho Git bị lộ: có thể tải lại toàn bộ mã nguồn và lịch sử commit."),
    _p(".git/config", H, r"\[core\]", "Cấu hình Git bị lộ (có thể chứa URL remote, thông tin xác thực)."),
    _p(".env", H, _ENV, "File biến môi trường bị lộ, thường chứa mật khẩu CSDL và khóa bí mật."),
    _p(".svn/entries", H, r"\A\d+\s*\n[\s\S]*\bdir\b", "Thư mục Subversion bị lộ, có thể khôi phục mã nguồn."),
    _p(".DS_Store", L, r"\A\x00\x00\x00\x01Bud1", "File .DS_Store của macOS làm lộ tên file/thư mục trên máy chủ."),
    _p("config.php.bak", H, _PHP, "Bản sao lưu file cấu hình PHP bị lộ, mã nguồn đọc được dưới dạng văn bản."),
    _p("config.php~", H, _PHP, "Bản sao lưu file cấu hình PHP bị lộ."),
    _p("wp-config.php.bak", H, _PHP, "Bản sao lưu cấu hình WordPress bị lộ (mật khẩu CSDL)."),
    _p("web.config", H, r"<configuration", "File web.config bị lộ, có thể chứa chuỗi kết nối CSDL."),
    _p(".htpasswd", H, r"^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./A-Za-z0-9]{13})", "File mật khẩu .htpasswd bị lộ."),
    _p("backup.zip", H, r"\APK\x03\x04", "File nén sao lưu bị lộ, có thể tải về toàn bộ dữ liệu."),
    _p("backup.tar.gz", H, r"\A\x1f\x8b", "File nén sao lưu bị lộ."),
    _p("backup.sql", H, _SQL, "Bản dump CSDL bị lộ."),
    _p("db.sql", H, _SQL, "Bản dump CSDL bị lộ."),
    _p("dump.sql", H, _SQL, "Bản dump CSDL bị lộ."),
    _p("database.sql", H, _SQL, "Bản dump CSDL bị lộ."),
    _p("phpinfo.php", M, r"PHP Version", "Trang phpinfo() làm lộ phiên bản PHP, đường dẫn, module và biến môi trường."),
    _p("info.php", M, r"PHP Version", "Trang phpinfo() làm lộ thông tin cấu hình máy chủ."),
    _p("server-status", M, r"Apache Server Status", "Trang trạng thái Apache công khai, lộ URL và địa chỉ client."),
    _p("server-info", M, r"Apache Server Information", "Trang thông tin Apache công khai, lộ cấu hình máy chủ."),
]

# Thư mục thường gặp để thử directory listing, ngoài các thư mục suy ra từ trang đã crawl.
COMMON_DIRS = [
    "uploads/", "upload/", "files/", "backup/", "backups/", "images/", "img/", "assets/", "static/",
    "logs/", "log/", "tmp/", "temp/", "admin/", "data/", "docs/", "css/", "js/",
    "ftp/", "config/", "conf/", "includes/", "lib/", "vendor/", "private/", "old/", "test/", "tests/",
]  # fmt: skip

LISTING_RE = re.compile(
    r"(<title>\s*Index of\s*/|<h1>\s*Index of\s*/|\bIndex of /|Directory listing for\s*/|<title>\s*Directory listing|<title>\s*listing directory\s*/)",
    re.IGNORECASE,
)

SIM_SOFT404 = 0.9
MAX_DIRS = 40
SENSITIVE_WORDS = ("admin", "backup", "private", "secret", "config", "db", "sql", "internal", "login", "tmp")

RECOMMENDATION_FILE = (
    "Xóa file khỏi thư mục web hoặc chặn truy cập ở cấp máy chủ (deny ... / location ~ /\\.); "
    "không đặt bản sao lưu, file cấu hình và thư mục điều khiển phiên bản trong webroot."
)
RECOMMENDATION_LISTING = "Tắt directory listing (Apache: Options -Indexes; Nginx: autoindex off) và thêm file index."


def _similar(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a[:5000], b[:5000], autojunk=False).ratio()


class ExposedFilesCheck(ActiveCheck):
    """Phát hiện file nhạy cảm bị lộ (.git, .env, backup, phpinfo), directory listing và robots.txt."""

    name = "exposed_files"

    def run(self, target: str, pages: list[Page]) -> list[Finding]:
        if not pages:
            return []  # crawler không tải được trang nào: mục tiêu không truy cập được, khỏi dò
        root = self._root(target)
        soft404 = self._soft404_baseline(root)
        findings: list[Finding] = []
        for probe in PROBES:
            if self.exhausted:
                break
            f = self._probe(root, probe, soft404)
            if f:
                findings.append(f)
        findings += self._directories(root, pages, soft404)
        findings += self._robots(root)
        return findings

    @staticmethod
    def _root(target: str) -> str:
        p = urlsplit(target)
        return urlunsplit((p.scheme, p.netloc, "/", "", ""))

    def _soft404_baseline(self, root: str) -> list[str]:
        """Yêu cầu vài đường dẫn ngẫu nhiên không tồn tại; nếu máy chủ trả 200 thì lưu nội dung làm mẫu."""
        bodies: list[str] = []
        for suffix in ("", ".php", "/"):
            resp = self.send("GET", root + "zz" + uuid.uuid4().hex[:12] + suffix)
            if resp is not None and resp.status_code == 200:
                bodies.append(resp.text)
        return bodies

    def _is_soft404(self, body: str, soft404: list[str]) -> bool:
        return any(_similar(body, b) >= SIM_SOFT404 for b in soft404)

    def _probe(self, root: str, probe: Probe, soft404: list[str]) -> Finding | None:
        url = root + probe.path
        resp = self.send("GET", url)
        if resp is None or resp.status_code != 200:
            return None
        raw = resp.content[:200_000].decode("latin-1")
        if not probe.signature.search(raw):
            return None  # nội dung không giống loại file này (có thể là trang soft 404)
        if self._is_soft404(resp.text, soft404):
            return None
        snippet = " ".join(raw[:80].split()) if probe.signature.pattern.find("\\x") < 0 else f"{len(resp.content)} byte"
        return Finding(
            type=EXPOSED_FILE,
            url=url,
            param=probe.path,
            severity=probe.severity,
            evidence=f"HTTP 200, nội dung khớp chữ ký của {probe.path}: {snippet!r}",
            description=probe.description,
            recommendation=RECOMMENDATION_FILE,
        )

    # ---------- directory listing ----------
    def _directories(self, root: str, pages: list[Page], soft404: list[str]) -> list[Finding]:
        dirs: list[str] = [root]
        for page in pages:
            path = urlsplit(page.url).path
            parts = [s for s in path.split("/") if s]
            if not path.endswith("/"):
                parts = parts[:-1]
            for i in range(1, len(parts) + 1):
                dirs.append(root + "/".join(parts[:i]) + "/")
        dirs += [root + d for d in COMMON_DIRS]
        findings: list[Finding] = []
        for url in list(dict.fromkeys(dirs))[:MAX_DIRS]:
            if self.exhausted:
                break
            resp = self.send("GET", url)
            if resp is None or resp.status_code != 200 or not LISTING_RE.search(resp.text):
                continue
            if self._is_soft404(resp.text, soft404):
                continue
            m = LISTING_RE.search(resp.text)
            findings.append(
                Finding(
                    type=DIRECTORY_LISTING,
                    url=url,
                    param="",
                    severity=Severity.MEDIUM,
                    evidence=f"HTTP 200, nội dung chứa: {m.group(0)!r}",
                    description="Máy chủ liệt kê nội dung thư mục, kẻ tấn công thấy được file không được liên kết.",
                    recommendation=RECOMMENDATION_LISTING,
                )
            )
        return findings

    # ---------- robots.txt ----------
    def _robots(self, root: str) -> list[Finding]:
        resp = self.send("GET", root + "robots.txt")
        if resp is None or resp.status_code != 200:
            return []
        text = resp.text
        if not re.search(r"(?im)^\s*(user-agent|disallow|allow|sitemap)\s*:", text):
            return []  # không phải robots.txt thật (ví dụ trang soft 404)
        disallowed = [
            m.group(1).strip()
            for m in re.finditer(r"(?im)^\s*disallow\s*:\s*(\S+)", text)
        ]
        sensitive = [d for d in disallowed if any(w in d.lower() for w in SENSITIVE_WORDS)]
        desc = "robots.txt công khai; các đường dẫn Disallow cho kẻ tấn công biết nơi cần dò."
        if sensitive:
            desc += " Đường dẫn có vẻ nhạy cảm: " + ", ".join(sensitive) + "."
        return [
            Finding(
                type=ROBOTS_TXT,
                url=root + "robots.txt",
                param="",
                severity=Severity.INFO,
                evidence=f"{len(disallowed)} dòng Disallow: " + (", ".join(disallowed[:10]) or "(không có)"),
                description=desc,
                recommendation="Không dùng robots.txt để giấu tài nguyên nhạy cảm; bảo vệ chúng bằng xác thực.",
            )
        ]
