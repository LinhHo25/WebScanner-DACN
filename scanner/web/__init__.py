"""Web UI Flask của WebScanner (chạy: python -m scanner.web)."""

from .app import create_app

__all__ = ["create_app"]
