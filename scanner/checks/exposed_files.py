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
from ..scope import is_excluded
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

# Thư mục thường gặp để thử directory listing. Chỉ là phần bổ sung: các thư mục suy ra từ trang đã
# crawl (đường dẫn và link) luôn được thử TRƯỚC, nên danh sách này không làm mất thư mục thật của ứng dụng.
COMMON_DIRS = [
    "uploads/", "upload/", "files/", "file/", "backup/", "backups/", "bak/", "images/", "img/", "assets/",
    "static/", "public/", "media/", "logs/", "log/", "tmp/", "temp/", "cache/", "admin/", "administrator/",
    "data/", "db/", "database/", "docs/", "doc/", "css/", "js/", "scripts/", "ftp/", "config/", "conf/",
    "configs/", "includes/", "include/", "inc/", "lib/", "libs/", "library/", "vendor/", "external/",
    "third-party/", "node_modules/", "src/", "app/", "private/", "old/", "dev/", "test/", "tests/",
    "download/", "downloads/", "export/", "dump/", "sql/", "install/", "setup/", "phpmyadmin/",
]  # fmt: skip

# Hậu tố bản sao lưu/đuôi file tạm do trình soạn thảo để lại cho file mã nguồn PHP đã biết.
BACKUP_SUFFIXES = (".bak", "~", ".old", ".orig", ".save", ".swp")
# File trong listing có đuôi này được tải thẳng để kiểm tra chữ ký (không cần đoán tên).
BACKUP_NAME_RE = re.compile(r"(\.(bak|old|orig|save|swp|sql|inc)|~)$", re.IGNORECASE)
CONFIG_WORDS = ("config", "settings", "conf", "database", "db", "connect", "secret", "credential", "password")
_PHP_OPEN = re.compile(r"<\?(php|=)", re.IGNORECASE)
_SCRIPT_EXT = (".php", ".inc", ".phtml")

LISTING_RE = re.compile(
    r"(<title>\s*Index of\s*/|<h1>\s*Index of\s*/|\bIndex of /|Directory listing for\s*/|<title>\s*Directory listing|<title>\s*listing directory\s*/)",
    re.IGNORECASE,
)

SIM_SOFT404 = 0.9
MAX_DIRS = 100  # thư mục đã thấy khi crawl luôn đứng trước, nên giới hạn này chỉ cắt bớt phần đoán
MAX_BACKUP_PROBES = 60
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
        self._listings = {}
        soft404 = self._soft404_baseline(root)
        findings: list[Finding] = []
        for probe in PROBES:
            if self.exhausted:
                break
            f = self._probe(root, probe, soft404)
            if f:
                findings.append(f)
        findings += self._directories(root, pages, soft404)
        findings += self._backups(root, pages, soft404)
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
    @staticmethod
    def _seen_dirs(root: str, pages: list[Page]) -> list[str]:
        """Thư mục suy ra từ URL các trang đã crawl và từ link trong trang (cùng origin), theo thứ tự gặp."""
        urls = [p.url for p in pages] + [link for p in pages for link in p.links]
        dirs: list[str] = [root]
        for u in urls:
            parts_url = urlsplit(u)
            if (parts_url.scheme, parts_url.netloc) != urlsplit(root)[:2]:
                continue
            path = parts_url.path
            parts = [s for s in path.split("/") if s]
            if not path.endswith("/"):
                parts = parts[:-1]
            for i in range(1, len(parts) + 1):
                dirs.append(root + "/".join(parts[:i]) + "/")
        return dirs

    def _directories(self, root: str, pages: list[Page], soft404: list[str]) -> list[Finding]:
        # thư mục thật của ứng dụng trước, danh sách đoán sau; nên MAX_DIRS chỉ cắt phần đoán
        dirs = self._seen_dirs(root, pages) + [root + d for d in COMMON_DIRS]
        findings: list[Finding] = []
        self._listings: dict[str, str] = {}
        for url in list(dict.fromkeys(dirs))[:MAX_DIRS]:
            if self.exhausted:
                break
            if is_excluded(url, self.exclude):
                continue
            resp = self.send("GET", url)
            if resp is None or resp.status_code != 200 or not LISTING_RE.search(resp.text):
                continue
            if self._is_soft404(resp.text, soft404):
                continue
            self._listings[url] = resp.text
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

    # ---------- bản sao lưu của file mã nguồn đã biết ----------
    def _backup_candidates(self, root: str, pages: list[Page]) -> list[str]:
        """URL cần thử: (1) file trong directory listing có đuôi kiểu sao lưu; (2) file script PHP đã thấy
        (khi crawl hoặc trong listing) cộng hậu tố .bak, ~, .old... File giống cấu hình được thử trước."""
        direct: list[str] = []
        scripts: list[str] = []
        for dir_url, html in self._listings.items():
            for href in re.findall(r'href="([^"?#]+)"', html):
                if href.startswith(("/", "http")) or href.endswith("/"):
                    continue  # bỏ "Parent Directory", thư mục con
                full = dir_url + href
                if BACKUP_NAME_RE.search(href):
                    direct.append(full)
                elif href.lower().endswith(_SCRIPT_EXT):
                    scripts.append(full)
        for page in pages:
            path = urlsplit(page.url).path
            if path.lower().endswith(_SCRIPT_EXT):
                scripts.append(root + path.lstrip("/"))
        scripts = list(dict.fromkeys(scripts))
        scripts.sort(key=lambda u: not any(w in u.lower() for w in CONFIG_WORDS))  # sort ổn định
        guessed = [u + suffix for u in scripts for suffix in BACKUP_SUFFIXES]
        out = [u for u in dict.fromkeys(direct + guessed) if not is_excluded(u, self.exclude)]
        return out[:MAX_BACKUP_PROBES]

    def _backups(self, root: str, pages: list[Page], soft404: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for url in self._backup_candidates(root, pages):
            if self.exhausted:
                break
            resp = self.send("GET", url)
            if resp is None or resp.status_code != 200:
                continue
            raw = resp.content[:200_000].decode("latin-1")
            # chữ ký chặt: mã PHP thô (máy chủ không thực thi file này) hoặc file tạm của vim
            if not (_PHP_OPEN.search(raw) or raw.startswith("b0VIM")):
                continue
            if self._is_soft404(resp.text, soft404):
                continue
            name = url[len(root):]
            findings.append(Finding(
                type=EXPOSED_FILE,
                url=url,
                param=name,
                severity=Severity.HIGH,
                evidence=f"HTTP 200, nội dung là mã nguồn PHP chưa được thực thi: {' '.join(raw[:60].split())!r}",
                description="Bản sao lưu/file tạm của mã nguồn bị lộ, có thể chứa mật khẩu CSDL và khóa bí mật.",
                recommendation=RECOMMENDATION_FILE,
            ))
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
