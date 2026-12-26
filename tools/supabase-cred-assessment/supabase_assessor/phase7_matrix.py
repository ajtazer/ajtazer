"""Phase 7 — Privilege Matrix.

Renders the per-resource privilege matrix to the console and provides the same
data to the report generators. The underlying cells were populated by the
database, storage, and auth phases.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from .models import AccessResult, Assessment, ResourcePermissions

# Column order and the attribute each column reads from a ResourcePermissions.
_COLUMNS: list[tuple[str, str]] = [
    ("SELECT", "select"),
    ("INSERT", "insert"),
    ("UPDATE", "update"),
    ("DELETE", "delete"),
    ("EXEC RPC", "execute_rpc"),
    ("STO READ", "storage_read"),
    ("STO WRITE", "storage_write"),
    ("STO DEL", "storage_delete"),
    ("FN INVOKE", "functions_invoke"),
    ("REALTIME", "realtime_access"),
]

# How each result renders in the console (symbol + Rich colour markup).
_SYMBOLS: dict[AccessResult, str] = {
    AccessResult.SUCCESS: "[green]✔[/green]",
    AccessResult.PERMISSION_DENIED: "[red]✖[/red]",
    AccessResult.UNAUTHORIZED: "[red]401[/red]",
    AccessResult.NOT_FOUND: "[dim]404[/dim]",
    AccessResult.ERROR: "[yellow]![/yellow]",
    AccessResult.INCONCLUSIVE: "[yellow]~[/yellow]",
    AccessResult.UNKNOWN: "[yellow]?[/yellow]",
    AccessResult.SKIPPED: "[dim]–[/dim]",
    AccessResult.NOT_TESTED: "[dim]·[/dim]",
}


def _cell(perms: ResourcePermissions, attr: str) -> str:
    """Return the rendered symbol for a single matrix cell."""
    value: AccessResult = getattr(perms, attr)
    return _SYMBOLS.get(value, "?")


def render_matrix(console: Console, assessment: Assessment) -> None:
    """Render the privilege matrix as a Rich table."""
    if not assessment.resources:
        console.print("[yellow]No resources discovered to build a matrix.[/yellow]")
        return

    table = Table(
        title="Phase 7 — Privilege Matrix",
        header_style="bold magenta",
        show_lines=False,
    )
    table.add_column("Resource", style="cyan", no_wrap=True)
    table.add_column("Kind", style="blue")
    for header, _attr in _COLUMNS:
        table.add_column(header, justify="center")

    # Sort so tables/rpcs/buckets group together for readability.
    for perms in sorted(assessment.resources, key=lambda r: (r.kind, r.name)):
        row = [perms.name, perms.kind]
        row.extend(_cell(perms, attr) for _header, attr in _COLUMNS)
        table.add_row(*row)

    console.print(table)
    console.print(
        "Legend: [green]✔[/green] allowed  [red]✖[/red] denied  "
        "[red]401[/red] unauthorized  [dim]404[/dim] not found  "
        "[yellow]~[/yellow] inconclusive  [yellow]?[/yellow] unknown  "
        "[yellow]![/yellow] error  [dim]–[/dim] skipped  [dim]·[/dim] not tested"
    )


def matrix_rows(assessment: Assessment) -> list[dict[str, str]]:
    """Return the matrix as plain dictionaries for the report generators."""
    rows: list[dict[str, str]] = []
    for perms in sorted(assessment.resources, key=lambda r: (r.kind, r.name)):
        row = {"resource": perms.name, "kind": perms.kind}
        for header, attr in _COLUMNS:
            row[header] = getattr(perms, attr).value
        rows.append(row)
    return rows


def matrix_headers() -> list[str]:
    """Return the matrix column headers (for HTML/Markdown tables)."""
    return ["resource", "kind"] + [h for h, _ in _COLUMNS]
