"""Điểm vào: `python -m scanner ...` (xem scanner/cli.py)."""

from .cli import main, print_result  # noqa: F401  (print_result giữ để tương thích)

if __name__ == "__main__":
    raise SystemExit(main())
