"""Đăng ký các plugin kiểm tra.

Gồm: headers (thụ động), sqli, xss, exposed_files (chủ động, kế thừa ActiveCheck).
Plugin mới chỉ cần thêm vào AVAILABLE_CHECKS là CLI và Web UI đều dùng được.
"""

from .base import ActiveCheck, BaseCheck
from .exposed_files import ExposedFilesCheck
from .headers import SecurityHeadersCheck
from .sqli import SqlInjectionCheck
from .xss import XssCheck

# tên ngắn -> lớp plugin (tên dùng cho tùy chọn --checks của CLI)
AVAILABLE_CHECKS: dict[str, type[BaseCheck]] = {
    SecurityHeadersCheck.name: SecurityHeadersCheck,
    SqlInjectionCheck.name: SqlInjectionCheck,
    XssCheck.name: XssCheck,
    ExposedFilesCheck.name: ExposedFilesCheck,
}


def default_checks() -> list[BaseCheck]:
    return [cls() for cls in AVAILABLE_CHECKS.values()]


def checks_by_name(names: list[str]) -> list[BaseCheck]:
    """Tạo plugin theo danh sách tên; báo lỗi nếu có tên không tồn tại."""
    unknown = [n for n in names if n not in AVAILABLE_CHECKS]
    if unknown:
        raise ValueError(
            f"Plugin không tồn tại: {', '.join(unknown)}. Có sẵn: {', '.join(AVAILABLE_CHECKS)}"
        )
    return [AVAILABLE_CHECKS[n]() for n in names]


__all__ = [
    "AVAILABLE_CHECKS", "ActiveCheck", "BaseCheck", "ExposedFilesCheck", "SecurityHeadersCheck",
    "SqlInjectionCheck", "XssCheck", "checks_by_name", "default_checks",
]
