"""Typer-based command-line interface for the Supabase credential assessor.

Safety posture:
    * Defaults to read-only checks.
    * ``--write-probes`` opts into non-destructive INSERT/UPDATE/DELETE and
      storage upload/delete validation.
    * ``--active`` opts into auth actions that can create a real user.
    * Nothing is sent until the operator confirms authorization, by typing the
      target host or passing ``--i-am-authorized``. It is recorded in the report.
Both optional flags print an explicit warning before running.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import typer
from rich.console import Console
from rich.panel import Panel

from .logging_config import configure_logging
from .orchestrator import run_assessment

app = typer.Typer(
    add_completion=False,
    help="Authorized impact-assessment tool for a leaked Supabase credential.",
    rich_markup_mode="rich",
)

console = Console()

_BANNER = (
    "[bold cyan]Supabase Credential Impact Assessor[/bold cyan]\n"
    "[dim]Authorized security assessment tooling — safe & read-only by "
    "default.[/dim]"
)


def _default_out_dir() -> Path:
    """Compute a timestamped default output directory under ./assessments."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path("assessments") / f"supabase-{stamp}"


def _confirm_authorization(target: str, confirmed: bool) -> dict[str, str]:
    """Require an explicit statement of authorization; return it for the report.

    With no terminal to answer the prompt this aborts, so an unattended run cannot
    start without the flag.
    """
    if not confirmed:
        typed = typer.prompt(
            f"Type {target} to confirm you are authorized to assess it "
            "(or pass --i-am-authorized)"
        )
        if typed.strip() != target:
            console.print("[bold red]Not confirmed.[/bold red] Nothing was sent.")
            raise typer.Exit(code=2)
    return {
        "target": target,
        "method": "flag" if confirmed else "typed target",
        "confirmed_at": datetime.now(timezone.utc).isoformat(),
    }


@app.command()
def assess(
    supabase_url: str = typer.Option(
        ...,
        "--url",
        "-u",
        help="Target Supabase project URL, e.g. https://abcd.supabase.co",
    ),
    supabase_key: Optional[str] = typer.Option(
        None,
        "--key",
        "-k",
        help="The leaked Supabase key. If omitted you are prompted securely.",
    ),
    out_dir: Optional[Path] = typer.Option(
        None,
        "--out",
        "-o",
        help="Output directory for reports/logs (default: ./assessments/...).",
    ),
    write_probes: bool = typer.Option(
        False,
        "--write-probes",
        help="OPTIONAL: run non-destructive INSERT/UPDATE/DELETE & storage "
        "upload/delete validation (0-row / temp-object techniques).",
    ),
    active: bool = typer.Option(
        False,
        "--active",
        help="OPTIONAL: allow auth actions that can create a real user "
        "(signup). Off by default.",
    ),
    authorized: bool = typer.Option(
        False,
        "--i-am-authorized",
        help="Confirm you are authorized to assess this project. Without it you "
        "are asked to type the target host before anything is sent.",
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Verbose console logging (DEBUG)."
    ),
) -> None:
    """Inventory a leaked Supabase credential and assess its impact."""
    console.print(Panel(_BANNER, border_style="cyan"))

    # Prompt for the key securely if it was not passed on the command line,
    # so it never lands in shell history.
    if not supabase_key:
        supabase_key = typer.prompt("Supabase key", hide_input=True)

    resolved_out = out_dir or _default_out_dir()
    resolved_out.mkdir(parents=True, exist_ok=True)
    log = configure_logging(resolved_out / "logs", verbose=verbose)
    log.info("Output directory: %s", resolved_out.resolve())

    # Loud, explicit warnings for the optional intrusive modes.
    if write_probes:
        console.print(
            "[yellow]⚠ --write-probes enabled: non-destructive write/delete "
            "validation will run (0-row filters, temporary objects).[/yellow]"
        )
    if active:
        console.print(
            "[red]⚠ --active enabled: auth actions that may create a real "
            "user will run. Ensure this is authorized.[/red]"
        )

    authorization = _confirm_authorization(
        urlsplit(supabase_url).hostname or supabase_url, authorized
    )
    log.info("Authorization confirmed: %s", authorization)

    try:
        assessment = asyncio.run(
            run_assessment(
                supabase_url=supabase_url,
                supabase_key=supabase_key,
                out_dir=resolved_out,
                console=console,
                write_probes=write_probes,
                active=active,
                authorization=authorization,
            )
        )
    except KeyboardInterrupt:  # pragma: no cover - interactive abort
        console.print("[red]Aborted by user.[/red]")
        raise typer.Exit(code=130)
    except Exception as exc:  # noqa: BLE001
        log.exception("Assessment failed")
        console.print(f"[red]Assessment failed:[/red] {exc}")
        raise typer.Exit(code=1)

    console.print(
        Panel(
            f"Overall risk: [bold]{assessment.overall_risk.value.upper()}[/bold]\n"
            f"Reports written to: [cyan]{resolved_out.resolve()}[/cyan]\n"
            f"  • report.md  • report.html  • raw.json  • summary.json",
            title="[bold green]Assessment complete[/bold green]",
            border_style="green",
        )
    )


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
