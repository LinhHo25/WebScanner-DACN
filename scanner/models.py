"""Các mô hình dữ liệu dùng chung cho crawler, plugin kiểm tra, CSDL và báo cáo."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Mức độ nghiêm trọng của một phát hiện (tăng dần)."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = [
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]


@dataclass
class Finding:
    """Kết quả chuẩn hóa mà mọi plugin kiểm tra đều trả về."""

    type: str  # ví dụ: "missing-security-header", "insecure-cookie"
    url: str
    param: str  # tham số / tên header / tên cookie liên quan ("" nếu không có)
    severity: Severity
    evidence: str
    description: str
    recommendation: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class FormInput:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class Form:
    action: str  # URL tuyệt đối
    method: str  # "GET" hoặc "POST"
    inputs: list[FormInput] = field(default_factory=list)


@dataclass
class Page:
    """Một trang mà crawler đã tải về."""

    url: str
    status_code: int
    depth: int
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)  # tên header viết thường
    set_cookies: list[str] = field(default_factory=list)  # từng dòng Set-Cookie
    links: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type.lower()
