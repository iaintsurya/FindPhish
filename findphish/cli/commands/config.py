"""The commands that show and change the configuration."""
from __future__ import annotations

import json
import os

import typer
from rich.table import Table

from findphish.cli.errors import FileProblem
from findphish.cli.output import stdout_console
from findphish.core.config import (build_settings, config_file_path, load_config,
                                   save_config)


def run_config_show(settings) -> int:
    """Show the settings that are in force and where they came from."""
    console = stdout_console()
    stored = load_config(settings.config_dir)

    table = Table(title="Settings", title_justify="left", show_header=False)
    table.add_column("setting", style="cyan")
    table.add_column("value")
    table.add_column("source")

    for key, value in sorted(settings.to_dict().items()):
        if key in stored and stored[key] == value:
            source = "config file"
        elif key in stored:
            source = "command line or environment"
        else:
            source = "default"
        table.add_row(key, str(value), source)

    console.print()
    console.print(table)
    console.print()
    console.print(f"  [dim]config file[/dim] {config_file_path(settings.config_dir)}")
    console.print(f"  [dim]cache directory[/dim] {settings.cache_dir}")
    console.print()
    return 0


def run_config_validate(settings) -> int:
    """Check that the configuration makes sense."""
    console = stdout_console()
    problems: list[str] = []

    if not 0.0 <= settings.suspicious_threshold <= 1.0:
        problems.append("the suspicious threshold has to be between 0 and 1")
    if not 0.0 <= settings.phishing_threshold <= 1.0:
        problems.append("the phishing threshold has to be between 0 and 1")
    if settings.suspicious_threshold > settings.phishing_threshold:
        problems.append("the suspicious threshold must not be higher than the "
                        "phishing threshold")
    if settings.recent_domain_days < 0:
        problems.append("the recent domain days must not be negative")
    if settings.recent_pdns_days < 0:
        problems.append("the recent passive dns days must not be negative")

    path = config_file_path(settings.config_dir)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as handle:
                json.load(handle)
        except (OSError, json.JSONDecodeError) as error:
            problems.append(f"the config file could not be read: {error}")

    console.print()
    if problems:
        for problem in problems:
            console.print(f"  [red]![/red] {problem}")
    else:
        console.print("  [green]the configuration looks fine[/green]")
    console.print()
    return 1 if problems else 0


def run_init(settings, output_format: str = "text") -> int:
    """Write a configuration file with the current settings."""
    data = build_settings(settings.config_dir, settings.cache_dir).to_dict()
    path = save_config(settings.config_dir, data)
    console = stdout_console()
    console.print()
    console.print(f"  [green]the configuration was written to[/green] {path}")
    console.print()
    return 0
