"""Permite ``python -m secure_vault ...``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
