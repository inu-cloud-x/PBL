"""Credential-free UTC diagnostics shared by lab components.

Machine-readable results remain on stdout; these diagnostics use stderr.
"""

import json
import logging
import sys
from datetime import datetime, timezone


class UTCFormatter(logging.Formatter):
    def formatTime(self, record, datefmt=None):
        return datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(UTCFormatter("KCG_LOG %(asctime)s %(name)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def safe(value: str) -> str:
    """Quote untrusted identifiers so newlines cannot forge another log line."""
    return json.dumps(value, ensure_ascii=True)
