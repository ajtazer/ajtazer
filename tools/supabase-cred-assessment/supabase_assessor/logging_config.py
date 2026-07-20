"""Centralised logging configuration.

Every request the tool makes is logged both to the console (via Rich) and to a
rotating file inside the output ``logs/`` directory, so the assessment leaves a
complete, timestamped audit trail.
"""

from __future__ import annotations

import logging
from pathlib import Path

from rich.logging import RichHandler

LOGGER_NAME = "supabase_assessor"


def configure_logging(log_dir: Path, verbose: bool = False) -> logging.Logger:
    """Configure and return the shared application logger.

    Args:
        log_dir: Directory in which the ``assessment.log`` file is written.
        verbose: When ``True`` the console handler emits DEBUG-level records.

    Returns:
        The configured module-level logger.
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    # Clear any handlers from a previous run in the same process (e.g. tests).
    logger.handlers.clear()

    # Console handler — colourful, human-friendly, respects the verbose flag.
    console_handler = RichHandler(
        rich_tracebacks=True,
        show_path=False,
        markup=False,
    )
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.addHandler(console_handler)

    # File handler — always DEBUG so the on-disk audit trail is complete.
    file_handler = logging.FileHandler(log_dir / "assessment.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-8s %(message)s")
    )
    logger.addHandler(file_handler)

    # Prevent double logging via the root logger.
    logger.propagate = False
    return logger


def get_logger() -> logging.Logger:
    """Return the shared logger (assumes :func:`configure_logging` ran)."""
    return logging.getLogger(LOGGER_NAME)
