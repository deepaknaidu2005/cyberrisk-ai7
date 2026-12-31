"""Structured rotating file and console logger for CyberRisk AI."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from backend.config import Config

_configured = False


def get_logger(name: str = "cyberrisk") -> logging.Logger:
    global _configured
    root = logging.getLogger("cyberrisk")
    if not _configured:
        root.setLevel(logging.INFO)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = RotatingFileHandler(
            Config.LOGS_DIR / "cyberrisk.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        root.addHandler(console_handler)

        root.propagate = False
        _configured = True

    if name == "cyberrisk" or name.startswith("cyberrisk."):
        return logging.getLogger(name)
    return logging.getLogger(f"cyberrisk.{name}")
