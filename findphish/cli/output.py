"""Writing the results out.

Two rules run through everything here:

  * the machine readable formats go to stdout and nothing else does
  * anything meant for a person goes to stderr, so it never gets mixed
    into a file that is being piped somewhere
"""
from __future__ import annotations

import csv
import io
import json
import os
import sys
from typing import Any, Iterable

from rich.console import Console
from rich.table import Table

from findphish.core.results import ScanResult, Verdict

# The colours used for the verdicts.
VERDICT_STYLE = {
    Verdict.PHISHING: "bold red",
    Verdict.SUSPICIOUS: "bold yellow",
    Verdict.SAFE: "bold green",
    Verdict.INVALID: "bold magenta",
    Verdict.UNKNOWN: "grey",
}

FORMAT_NAMES = ("text", "json", "jsonl", "csv")


def stdout_console() -> Console:
    """The console for machine readable output."""
    return Console(file=sys.stdout, no_color=bool(os.environ.get("NO_COLOR")))


def stderr_console() -> Console:
    """The console for messages meant for a person."""
    return Console(file=sys.stderr, no_color=bool(os.environ.get("NO_COLOR")))


def verdict_text(result: ScanResult) -> str:
    """A short sentence about the result."""
    if result.verdict is Verdict.PHISHING:
        return "This link looks like a phishing page. Do not open it."
    if result.verdict is Verdict.SUSPICIOUS:
        return "Something about this link looks off. Check where it came from."
    if result.verdict is Verdict.SAFE:
        return "No signs of phishing were found in this link."
    if result.verdict is Verdict.INVALID:
        return f"This link cannot be checked: {result.invalid_reason}"
    return "This link could not be checked."


def render_result(result: ScanResult, console: Console, explain: bool = False,
                  explanation=None) -> None:
    """Show one result to a person."""
    style = VERDICT_STYLE.get(result.verdict, "")
    console.print()
    console.print(f"  [bold]{result.display_url or result.url}[/bold]")
    if result.host:
        console.print(f"  [dim]host[/dim] {result.host}")
    if result.model_score is not None:
        console.print(f"  [dim]model[/dim] {result.model_score:.1%}")

    feed_state = result.feed_state.value.replace("_", " ")
    console.print(f"  [dim]live lists[/dim] {feed_state}")
    if result.domain_age_days is not None:
        console.print(f"  [dim]domain age[/dim] {result.domain_age_days} days")
    if result.pdns_age_days is not None:
        console.print(f"  [dim]passive dns[/dim] first seen {result.pdns_age_days} days ago")
    if result.redirected_to:
        console.print(f"  [dim]goes to[/dim] {result.redirected_to}")

    console.print()
    console.print(f"  [{style}]{result.verdict.value.upper()}[/{style}]")
    console.print(f"  {verdict_text(result)}")

    if explanation is not None and getattr(explanation, "contributions", None):
        console.print()
        console.print("  [bold]why[/bold]")
        table = Table(show_header=False, box=None, pad_edge=False)
        table.add_column("feature", style="cyan")
        table.add_column("value")
        table.add_column("pull")
        for item in explanation.contributions:
            direction = "towards phishing" if item.contribution > 0 else "towards safe"
            table.add_row(item.feature, str(item.value),
                          f"{item.contribution:+.3f} {direction}")
        console.print(table)

    if result.warnings:
        console.print()
        for warning in result.warnings:
            console.print(f"  [yellow]![/yellow] {warning}")
    console.print()


def render_summary(results: list[ScanResult], console: Console) -> None:
    """Show how a batch of links turned out."""
    table = Table(title="Summary", title_justify="left")
    table.add_column("verdict")
    table.add_column("links", justify="right")

    counts = {verdict: 0 for verdict in Verdict}
    for result in results:
        counts[result.verdict] = counts.get(result.verdict, 0) + 1
    for verdict in (Verdict.PHISHING, Verdict.SUSPICIOUS, Verdict.SAFE,
                    Verdict.INVALID, Verdict.UNKNOWN):
        if counts.get(verdict):
            table.add_row(f"[{VERDICT_STYLE[verdict]}]{verdict.value}[/]", str(counts[verdict]))
    console.print()
    console.print(table)


def to_json(results: Iterable[ScanResult]) -> str:
    """The results as one json document."""
    payload = {
        "schema_version": "1.0",
        "results": [result.to_dict() for result in results],
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def to_jsonl(results: Iterable[ScanResult]) -> str:
    """The results as one json object per line."""
    lines = [json.dumps(result.to_dict(), sort_keys=False) for result in results]
    return "\n".join(lines)


def to_csv(results: Iterable[ScanResult]) -> str:
    """The results as a csv table."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["url", "host", "verdict", "model_score", "feed_state",
                     "domain_age_days", "passive_dns_age_days", "redirected_to",
                     "warnings"])
    for result in results:
        writer.writerow([
            result.display_url or result.url,
            result.host,
            result.verdict.value,
            "" if result.model_score is None else f"{result.model_score:.4f}",
            result.feed_state.value,
            "" if result.domain_age_days is None else result.domain_age_days,
            "" if result.pdns_age_days is None else result.pdns_age_days,
            result.redirected_to or "",
            "; ".join(result.warnings),
        ])
    return buffer.getvalue()


def write_output(text: str, output: str | None) -> None:
    """Write machine readable output to a file or to stdout."""
    if not output:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return
    directory = os.path.dirname(os.path.abspath(output))
    if directory:
        os.makedirs(directory, exist_ok=True)
    temporary = output + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temporary, output)


def render_format(results: list[ScanResult], output_format: str,
                  output: str | None = None) -> None:
    """Write the results in the format that was asked for."""
    if output_format == "json":
        write_output(to_json(results), output)
    elif output_format == "jsonl":
        write_output(to_jsonl(results), output)
    elif output_format == "csv":
        write_output(to_csv(results), output)
    else:
        console = stdout_console()
        for result in results:
            render_result(result, console)
        render_summary(results, console)
