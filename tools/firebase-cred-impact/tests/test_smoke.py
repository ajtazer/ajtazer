"""Offline smoke tests: the package imports and the CLI responds to ``--help``.

These do not touch the network or any Firebase project; they only exercise
packaging-level wiring (importability, version metadata, console entry point).
"""

from __future__ import annotations

from typer.testing import CliRunner

from firebase_impact import __version__
from firebase_impact.cli import app

runner = CliRunner()


def test_version_is_non_empty_string() -> None:
    assert isinstance(__version__, str)
    assert __version__


def test_cli_help_exits_zero() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Usage" in result.output
