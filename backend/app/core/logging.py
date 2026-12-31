import json
import logging
import sys
from datetime import datetime, timezone

from app.core.config import settings


class StructuredFormatter(logging.Formatter):
    """JSON-structured log formatter for structured logging / observability."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)
        # Add structured context fields if present
        if hasattr(record, "request_id"):
            log_entry["request_id"] = record.request_id
        if hasattr(record, "host_id"):
            log_entry["host_id"] = record.host_id
        # Preserve extra kwargs passed via extra={}
        for key in (
            "request_id",
            "host_id",
            "event_type",
            "event_id",
            "action_id",
        ):
            if key in record.__dict__ and key not in log_entry:
                log_entry[key] = record.__dict__[key]
        return json.dumps(log_entry)


def get_logger(name: str) -> logging.Logger:
    """Get a structured logger instance."""
    logger = logging.getLogger(name)
    logger.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredFormatter())

    if not logger.level:
        logger.setLevel(logging.INFO)

    # Only add handler if not already configured
    if not any(h.name == "structured" for h in logger.handlers):
        logger.addHandler(handler)

    return logger


# Root application logger
app_logger = get_logger("aiva-ks")

# Convenience shorthand
def info(msg: str, **kwargs):
    extra = kwargs
    app_logger.info(msg, extra={"structured_extra": json.dumps(kwargs) if kwargs else "{}"})


def warning(msg: str, **kwargs):
    extra = kwargs
    app_logger.warning(msg, extra={"structured_extra": json.dumps(kwargs) if kwargs else "{}"})


def error(msg: str, **kwargs):
    extra = kwargs
    app_logger.error(msg, extra={"structured_extra": json.dumps(kwargs) if kwargs else "{}"})


def debug(msg: str, **kwargs):
    extra = kwargs
    app_logger.debug(msg, extra={"structured_extra": json.dumps(kwargs) if kwargs else "{}"})