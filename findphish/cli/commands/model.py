"""The commands that describe the model."""
from __future__ import annotations

import typer
from rich.table import Table

from findphish.cli.output import stdout_console
from findphish.core.config import Settings
from findphish.core.inference import model_info
from findphish.core.resources import manifest


def run_model_info(settings: Settings) -> int:
    """Show what the model is and where it came from."""
    console = stdout_console()
    info = model_info()

    table = Table(title="Model", title_justify="left", show_header=False)
    table.add_column("name", style="cyan")
    table.add_column("value")
    table.add_row("file", info.path)
    table.add_row("present", "yes" if info.exists else "no")
    table.add_row("size", f"{info.size} bytes" if info.size else "-")
    table.add_row("checksum", info.sha256[:16] + "..." if info.sha256 else "-")
    if info.checksum_ok is True:
        table.add_row("checksum matches", "[green]yes[/green]")
    elif info.checksum_ok is False:
        table.add_row("checksum matches", "[red]no, the file looks damaged[/red]")
    else:
        table.add_row("checksum matches", "no manifest to check against")
    table.add_row("features in the model", str(info.feature_count) if info.feature_count else "-")
    table.add_row("features in the code", str(info.expected_features))
    table.add_row("compatible", "[green]yes[/green]" if info.feature_count == info.expected_features
                  else "[red]no[/red]")

    console.print()
    console.print(table)
    console.print()
    console.print("  [dim]The model is a pickle file. It is only ever loaded from "
                  "the copy that came with FindPhish, never from a file you "
                  "point it at, because loading a pickle runs code.[/dim]")
    console.print()
    return 0 if info.exists and info.feature_count == info.expected_features else 1


def run_model_status(settings: Settings) -> int:
    """Show whether the model can be used right now."""
    console = stdout_console()
    info = model_info()
    console.print()
    if not info.exists:
        console.print("  [red]the model is missing[/red]")
        console.print(f"  [dim]expected it at {info.path}[/dim]")
        console.print("  [dim]train it with 'python src/build_dataset.py' and "
                      "'python src/train_model.py'[/dim]")
        console.print()
        return 1
    if info.feature_count and info.feature_count != info.expected_features:
        console.print("  [red]the model and the code do not match[/red]")
        console.print(f"  [dim]the model was trained on {info.feature_count} features "
                      f"and the code produces {info.expected_features}[/dim]")
        console.print()
        return 1
    console.print("  [green]the model is ready to use[/green]")
    console.print(f"  [dim]{info.path}[/dim]")
    console.print()
    return 0
