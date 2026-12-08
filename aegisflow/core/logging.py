"""Structured UTC logging for AegisFlow."""

from __future__ import annotations

import logging
import sys
from datetime import datetime, timezone


class UTCFormatter(logging.Formatter):
    """Formats log timestamps in ISO-8601 UTC."""

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        dt = datetime.fromtimestamp(record.created, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Return a configured UTC logger."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(UTCFormatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"))
        logger.addHandler(handler)
        logger.propagate = False
    logger.setLevel(level)
    return logger
