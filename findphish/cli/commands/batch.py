"""The command that checks a file of links."""
from __future__ import annotations

import os
from dataclasses import dataclass

import typer
from rich.progress import Progress, TextColumn, BarColumn

from findphish.cli.errors import FileProblem
from findphish.cli.output import render_format, stderr_console, stdout_console
from findphish.core.config import Settings
from findphish.core.inference import Scanner
from findphish.core.results import ScanResult, Verdict

# The largest file we will read.
MAX_BATCH_BYTES = 20 * 1024 * 1024

# The most links we will check in one go.
MAX_BATCH_LINES = 100_000


@dataclass
class BatchEntry:
    """One line of the file."""

    line_number: int
    raw: str
    url: str | None = None
    error: str = ""


def read_entries(path: str) -> list[BatchEntry]:
    """Read the links out of a file, keeping the invalid ones visible."""
    if not os.path.exists(path):
        raise FileProblem(f"there is no file at {path}")
    try:
        size = os.path.getsize(path)
    except OSError as error:
        raise FileProblem(f"the file could not be read: {error}") from error
    if size > MAX_BATCH_BYTES:
        raise FileProblem(f"the file is larger than {MAX_BATCH_BYTES // (1024 * 1024)} MB")

    entries: list[BatchEntry] = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if number > MAX_BATCH_LINES:
                break
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            entries.append(BatchEntry(line_number=number, raw=text))
    return entries


def run_batch(path: str, settings: Settings, output_format: str = "text",
              output: str | None = None) -> int:
    """Check every link in a file."""
    entries = read_entries(path)
    scanner = Scanner(settings)
    results: list[ScanResult] = []
    invalid: list[BatchEntry] = []
    console = stderr_console()

    with Progress(TextColumn("[progress.description]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}"),
                  console=console, transient=True) as progress:
        task = progress.add_task("checking links", total=len(entries))
        for entry in entries:
            result = scanner.scan(entry.raw)
            if result.verdict is Verdict.INVALID:
                entry.error = result.invalid_reason
                invalid.append(entry)
            else:
                results.append(result)
            progress.advance(task)

    if invalid:
        console.print()
        console.print(f"[magenta]{len(invalid)} links could not be checked[/magenta]")
        for entry in invalid[:20]:
            console.print(f"  [dim]line {entry.line_number}[/dim] {entry.raw} "
                          f"[dim]{entry.error}[/dim]")
        if len(invalid) > 20:
            console.print(f"  [dim]and {len(invalid) - 20} more[/dim]")

    render_format(results, output_format, output)
    return 1 if any(r.verdict in (Verdict.PHISHING, Verdict.SUSPICIOUS)
                    for r in results) else 0
