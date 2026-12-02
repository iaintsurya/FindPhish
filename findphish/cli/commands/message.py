"""The command that inspects a pasted message."""
from __future__ import annotations

import json
import os
import sys

from rich.table import Table

from findphish.cli.output import stderr_console, stdout_console, write_output
from findphish.core.config import Settings
from findphish.core.inference import Scanner
from findphish.core.message import analyse_message
from findphish.core.privacy import redact_url
from findphish.core.results import Verdict

# The largest message that is read, so a huge file cannot be pulled into
# memory by accident.
MAX_MESSAGE_BYTES = 2 * 1024 * 1024


def read_message(source: str) -> str:
    """Read the message from a file or from what was typed."""
    if os.path.exists(source):
        size = os.path.getsize(source)
        if size > MAX_MESSAGE_BYTES:
            raise ValueError(
                f"the message is {size} bytes, which is larger than the "
                f"{MAX_MESSAGE_BYTES} bytes this command will read")
        with open(source, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    return source


def render_message(analysis, results, console) -> None:
    """Show what was found in the message."""
    console.print()
    console.print(f"  [bold]the message[/bold] {analysis.words} words")

    console.print()
    console.print("  [bold]the links in it[/bold]")
    if not results:
        console.print("    there are no links in this message")
    else:
        table = Table(show_header=True, box=None, pad_edge=False)
        table.add_column("link", style="cyan")
        table.add_column("verdict")
        table.add_column("model")
        for result in results:
            style = ("bold red" if result.verdict is Verdict.PHISHING else
                     "bold yellow" if result.verdict is Verdict.SUSPICIOUS else
                     "bold green" if result.verdict is Verdict.SAFE else "")
            score = ("" if result.model_score is None
                     else f"{result.model_score:.0%}")
            table.add_row(redact_url(result.display_url or result.url),
                          f"[{style}]{result.verdict.value}[/]", score)
        console.print(table)

    console.print()
    console.print("  [bold]what the wording is doing[/bold]")
    if not analysis.signals:
        console.print("    none of the usual phrases turned up")
    else:
        table = Table(show_header=False, box=None, pad_edge=False)
        table.add_column("what it does", style="cyan")
        table.add_column("the words")
        table.add_column("how often", justify="right")
        for signal in analysis.signals:
            table.add_row(signal.category, f'"{signal.phrase}"',
                          str(signal.count))
        console.print(table)

    console.print()
    console.print(f"  [dim]{analysis.note}[/dim]")
    console.print()


def run_message(source: str, settings: Settings, output_format: str = "text",
                output: str | None = None, redact: bool = True) -> int:
    """Read a message, check the links in it and write the answer out."""
    try:
        text = read_message(source)
    except ValueError as error:
        stderr_console().print(f"[red]![/red] {error}")
        return 2
    except OSError as error:
        stderr_console().print(f"[red]![/red] the message could not be read: {error}")
        return 2

    analysis = analyse_message(text)

    scanner = Scanner(settings)
    results = []
    for url in analysis.links:
        results.append(scanner.scan(url))

    if output_format == "text":
        render_message(analysis, results, stdout_console())
    elif output_format == "json":
        payload = {
            "schema_version": "1.0",
            "message": analysis.to_dict(),
            "results": [result.to_dict() for result in results],
        }
        write_output(json.dumps(payload, indent=2), output)
    elif output_format == "jsonl":
        lines = [json.dumps(result.to_dict()) for result in results]
        write_output("\n".join(lines), output)
    else:
        stderr_console().print(f"[red]![/red] unknown format {output_format}")

    if any(result.verdict in (Verdict.PHISHING, Verdict.SUSPICIOUS)
           for result in results):
        return 1
    return 0
