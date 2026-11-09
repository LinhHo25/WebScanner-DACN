"""Giao diện chung cho các plugin kiểm tra.

Mỗi nhóm lỗ hổng là một lớp con của BaseCheck, nằm trong file riêng,
nên hai người có thể làm song song mà không đụng code của nhau.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import Finding, Page


class BaseCheck(ABC):
    name: str = "base"  # tên ngắn, dùng để log và chọn plugin từ CLI

    @abstractmethod
    def run(self, target: str, pages: list[Page]) -> list[Finding]:
        """Phân tích các trang đã crawl của `target` và trả về danh sách phát hiện."""
