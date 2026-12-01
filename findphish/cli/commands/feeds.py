"""The commands that look after the live lists."""
from __future__ import annotations

import time

import typer
from rich.table import Table

from findphish.cli.output import stderr_console, stdout_console
from findphish.core.config import Settings
from findphish.services.live_intelligence import FEEDS, feed_status, refresh_feed


def run_feeds_status(settings: Settings) -> int:
    """Show what is known about the live lists.

    Nothing is downloaded here on purpose. A command that quietly goes to
    the network is a surprise for whoever is running it.
    """
    console = stdout_console()
    table = Table(title="Live phishing lists", title_justify="left")
    table.add_column("feed", style="cyan")
    table.add_column("state")
    table.add_column("entries", justify="right")
    table.add_column("age")
    table.add_column("last refreshed")

    problems = 0
    for feed in FEEDS:
        status = feed_status(settings.cache_dir, feed)
        if status.age_seconds is None:
            age = "never"
        elif status.age_seconds < 3600:
            age = f"{int(status.age_seconds // 60)} minutes ago"
        elif status.age_seconds < 86400:
            age = f"{int(status.age_seconds // 3600)} hours ago"
        else:
            age = f"{int(status.age_seconds // 86400)} days ago"

        style = "green" if status.state == "ready" else "yellow"
        table.add_row(feed.name, f"[{style}]{status.state}[/{style}]",
                      str(status.entries), age, status.last_success or "-")
        if status.state != "ready":
            problems += 1

    console.print()
    console.print(table)
    console.print()
    if problems:
        console.print("  [yellow]Some lists are not ready. Run "
                      "'findphish feeds refresh' to download them.[/yellow]")
    else:
        console.print("  [green]Every list is ready.[/green]")
    console.print()
    return 0


def run_feeds_refresh(settings: Settings) -> int:
    """Download the live lists again."""
    console = stderr_console()
    failed = 0
    for feed in FEEDS:
        console.print(f"[dim]downloading[/dim] {feed.name} ...")
        outcome = refresh_feed(settings.cache_dir, feed)
        if outcome == "refreshed":
            status = feed_status(settings.cache_dir, feed)
            console.print(f"  [green]{feed.name} was updated[/green] "
                          f"[dim]{status.entries} entries[/dim]")
        else:
            failed += 1
            status = feed_status(settings.cache_dir, feed)
            if status.entries:
                console.print(f"  [yellow]{feed.name} could not be downloaded, "
                              f"the older copy is still being used[/yellow]")
            else:
                console.print(f"  [red]{feed.name} could not be downloaded and "
                              f"there is no older copy[/red]")
    return 1 if failed else 0
