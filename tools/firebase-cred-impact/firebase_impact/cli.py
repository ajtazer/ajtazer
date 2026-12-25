"""Command-line interface (Typer).

Two ways to supply the exposed configuration:

* Individual options (``--project-id``, ``--api-key``, …).
* A ``firebaseConfig`` JSON object via ``--config-json`` (inline string or
  ``@path/to/file.json``).

The tool is **read-only by default**. Mutating probes are gated behind explicit
flags:

* ``--active``        enables auth account-creation and Firestore/RTDB write probes.
* ``--storage-write`` enables the Cloud Storage upload/delete probe.

Nothing is sent until the operator confirms authorization, by typing the project
id or passing ``--i-am-authorized``. The confirmation is recorded in the report.

Example::

    firebase-impact assess \\
        --project-id my-proj --api-key AIza... \\
        --output ./assessment-out

    firebase-impact assess --config-json @firebaseConfig.json -o ./out
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .logging_setup import configure_logging, get_logger
from .models import AccessState, FirebaseConfig, RiskLevel
from .orchestrator import run_assessment

app = typer.Typer(
    add_completion=False,
    help="Read-only impact assessment for exposed Firebase credentials (defensive security).",
    no_args_is_help=True,
)
console = Console()


# --------------------------------------------------------------------------- #
# Config construction helpers
# --------------------------------------------------------------------------- #
def _load_config(
    config_json: Optional[str],
    project_id: Optional[str],
    api_key: Optional[str],
    app_id: Optional[str],
    auth_domain: Optional[str],
    storage_bucket: Optional[str],
    messaging_sender_id: Optional[str],
    database_url: Optional[str],
) -> FirebaseConfig:
    """Build a :class:`FirebaseConfig` from either a JSON object or discrete flags."""
    if config_json:
        raw = config_json
        if raw.startswith("@"):
            path = Path(raw[1:]).expanduser()
            raw = path.read_text(encoding="utf-8")
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise typer.BadParameter(f"--config-json is not valid JSON: {exc}") from exc
        cfg = FirebaseConfig.from_firebase_config_object(obj)
        # Allow discrete flags to override / supplement the JSON object.
        overrides = {
            "app_id": app_id,
            "auth_domain": auth_domain,
            "storage_bucket": storage_bucket,
            "messaging_sender_id": messaging_sender_id,
            "database_url": database_url,
        }
        for field, value in overrides.items():
            if value:
                setattr(cfg, field, value)
        return cfg

    if not project_id or not api_key:
        raise typer.BadParameter(
            "Provide either --config-json, or both --project-id and --api-key."
        )
    return FirebaseConfig(
        project_id=project_id,
        api_key=api_key,
        app_id=app_id,
        auth_domain=auth_domain,
        storage_bucket=storage_bucket,
        messaging_sender_id=messaging_sender_id,
        database_url=database_url,
    )


# --------------------------------------------------------------------------- #
# Authorization gate
# --------------------------------------------------------------------------- #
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


# --------------------------------------------------------------------------- #
# Console summary
# --------------------------------------------------------------------------- #
_RISK_STYLE = {
    RiskLevel.CRITICAL: "bold white on red",
    RiskLevel.HIGH: "bold red",
    RiskLevel.MEDIUM: "bold yellow",
    RiskLevel.LOW: "bold green",
    RiskLevel.INFO: "bold cyan",
}


def _print_summary(result) -> None:
    """Render a colored console summary of the assessment."""
    style = _RISK_STYLE[result.overall_risk]
    console.print(
        Panel(
            f"[b]Project:[/b] {result.config.get('project_id')}\n"
            f"[b]Overall risk:[/b] [{style}] {result.overall_risk.value.upper()} [/]\n"
            f"[b]Affected:[/b] {', '.join(result.affected_services)}",
            title="Impact Assessment Result",
            border_style="cyan",
        )
    )

    table = Table(title="Privilege Matrix", show_lines=True)
    table.add_column("Service", style="bold")
    table.add_column("Capability")
    table.add_column("Verdict")
    for svc, caps in result.privilege_matrix.items():
        first = True
        for cap, verdict in caps.items():
            style_v = (
                "green"
                if verdict == AccessState.ACCESSIBLE.value
                else (
                    "yellow"
                    if verdict
                    in (AccessState.AUTH_REQUIRED.value, AccessState.DENIED.value)
                    else "dim"
                )
            )
            table.add_row(svc if first else "", cap, f"[{style_v}]{verdict}[/]")
            first = False
    console.print(table)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
@app.command()
def assess(
    project_id: Optional[str] = typer.Option(
        None, "--project-id", "-p", help="Firebase project id."
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", "-k", help="Exposed Firebase Web API key."
    ),
    app_id: Optional[str] = typer.Option(
        None, "--app-id", help="Firebase App ID (optional)."
    ),
    auth_domain: Optional[str] = typer.Option(
        None, "--auth-domain", help="Auth domain (optional)."
    ),
    storage_bucket: Optional[str] = typer.Option(
        None, "--storage-bucket", help="Storage bucket (optional)."
    ),
    messaging_sender_id: Optional[str] = typer.Option(
        None, "--messaging-sender-id", help="Messaging sender id (optional)."
    ),
    database_url: Optional[str] = typer.Option(
        None, "--database-url", help="Realtime Database URL (optional)."
    ),
    config_json: Optional[str] = typer.Option(
        None,
        "--config-json",
        help="firebaseConfig JSON object (inline) or @path/to/file.json.",
    ),
    output: Path = typer.Option(
        Path("./firebase-assessment"), "--output", "-o", help="Output directory."
    ),
    function_name: list[str] = typer.Option(
        [],
        "--function",
        help="Known HTTPS function name to assess (repeatable; never brute-forced).",
    ),
    region: list[str] = typer.Option(
        [],
        "--region",
        help="Cloud Functions region(s) for endpoint construction (repeatable).",
    ),
    active: bool = typer.Option(
        False,
        "--active",
        help="Enable MUTATING probes (auth account creation, Firestore/RTDB writes).",
    ),
    storage_write: bool = typer.Option(
        False,
        "--storage-write",
        help="Enable Cloud Storage upload/delete probe (disposable object).",
    ),
    authorized: bool = typer.Option(
        False,
        "--i-am-authorized",
        help="Confirm you are authorized to assess this project. Without it you are "
        "asked to type the project id before anything is sent.",
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Verbose (DEBUG) console logging."
    ),
) -> None:
    """Assess the impact of an exposed Firebase credential (safe/read-only by default)."""
    out_dir = output.expanduser().resolve()
    configure_logging(out_dir / "logs", verbose=verbose)
    logger = get_logger()

    try:
        config = _load_config(
            config_json,
            project_id,
            api_key,
            app_id,
            auth_domain,
            storage_bucket,
            messaging_sender_id,
            database_url,
        )
    except (typer.BadParameter, ValueError) as exc:
        console.print(f"[bold red]Configuration error:[/] {exc}")
        raise typer.Exit(code=2)

    # Loud, explicit banner about the operating mode so the operator is never
    # surprised by a mutating run.
    mutating = active or storage_write
    mode = "READ-ONLY"
    if mutating:
        extras = []
        if active:
            extras.append("auth/firestore/rtdb writes")
        if storage_write:
            extras.append("storage upload/delete")
        mode = f"ACTIVE — mutating probes enabled: {', '.join(extras)}"
    console.print(
        Panel(
            f"Mode: [bold]{mode}[/]\nProject: {config.project_id}\nOutput: {out_dir}",
            title="firebase-impact-tool",
            border_style="red" if mutating else "magenta",
        )
    )
    if mutating:
        console.print(
            Panel(
                "[bold]⚠  MUTATING PROBES ENABLED[/]\n"
                "This run will [bold]create and immediately delete[/] disposable, clearly-labeled "
                "resources on the target project to measure write access.\n"
                "Only proceed if your rules of engagement [bold]explicitly authorize[/] write testing "
                "against this project. Each probe cleans up after itself, but any write leaves audit-log "
                "traces on the target.",
                title="⚠  Authorization required",
                border_style="bold red",
            )
        )
    authorization = _confirm_authorization(config.project_id, authorized)
    logger.info("Authorization confirmed: %s", authorization)
    logger.info("Starting assessment in mode: %s", mode)

    try:
        result = asyncio.run(
            run_assessment(
                config,
                out_dir,
                active=active,
                storage_write=storage_write,
                function_names=list(function_name),
                regions=list(region) or None,
                console=console,
                authorization=authorization,
            )
        )
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted by operator.[/]")
        raise typer.Exit(code=130)
    except (
        Exception
    ) as exc:  # noqa: BLE001 — top-level guard: report, don't crash ugly.
        logger.exception("Assessment failed")
        console.print(f"[bold red]Assessment failed:[/] {exc}")
        raise typer.Exit(code=1)

    _print_summary(result)
    console.print(
        f"\n[green]Reports written to[/] [b]{out_dir}[/] "
        "(report.md, report.html, summary.json, raw_results.json, logs/)."
    )


@app.command()
def version() -> None:
    """Print the tool version."""
    console.print(f"firebase-impact-tool {__version__}")


def main() -> None:
    """Entry point for ``python -m firebase_impact`` and console-script."""
    app()


if __name__ == "__main__":
    sys.exit(app())
