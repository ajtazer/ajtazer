"""Shared runtime context passed to every assessment phase."""

from __future__ import annotations

from dataclasses import dataclass

from rich.console import Console

from .httpclient import AsyncHttpClient
from .models import FirebaseConfig


@dataclass
class PhaseContext:
    """Bundle of shared state handed to each phase runner.

    Attributes:
        config: The (validated) exposed Firebase configuration.
        client: Shared async HTTP client (also owns evidence collection).
        console: Rich console for user-facing output.
        active: Master switch enabling probes that CREATE/MODIFY resources
            (e.g. auth user creation, database write probes). Defaults to
            ``False`` — the tool is read-only unless this is set.
        storage_write: Enables the storage upload/delete probe specifically.
    """

    config: FirebaseConfig
    client: AsyncHttpClient
    console: Console
    active: bool = False
    storage_write: bool = False
