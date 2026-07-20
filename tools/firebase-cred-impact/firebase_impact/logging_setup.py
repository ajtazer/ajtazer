"""Structured logging configuration.

Produces two sinks:

* A colored, human-readable console handler (via ``rich``).
* A plain-text file handler under ``<output>/logs/assessment.log`` containing a
  full, timestamped trace of the run for evidence purposes.

Log records are deliberately free of raw secrets; callers should log masked
values only.
"""

from __future__ import annotations

import logging
from pathlib import Path

from rich.logging import RichHandler


def configure_logging(log_dir: Path, verbose: bool = False) -> logging.Logger:
    """Configure and return the package logger.

    Args:
        log_dir: Directory in which ``assessment.log`` will be written.
        verbose: When ``True`` the console handler emits DEBUG records.

    Returns:
        The configured ``firebase_impact`` logger.
    """
    log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("firebase_impact")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()          # idempotent across repeated CLI invocations
    logger.propagate = False

    # Console handler — pretty, colored, timestamps managed by rich.
    console_handler = RichHandler(
        rich_tracebacks=True,
        show_path=False,
        markup=False,
        show_time=True,
    )
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_handler.setFormatter(logging.Formatter("%(message)s"))

    # File handler — full-fidelity trace persisted alongside the report.
    file_handler = logging.FileHandler(log_dir / "assessment.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
    )

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    return logger


def get_logger() -> logging.Logger:
    """Return the shared package logger (configured lazily by ``configure_logging``)."""
    return logging.getLogger("firebase_impact")
