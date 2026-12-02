"""The command that inspects a link in detail."""
from __future__ import annotations

import json

from rich.table import Table

from findphish.cli.output import stderr_console, stdout_console, write_output
from findphish.core.config import Settings
from findphish.core.inspection import inspect, verdict_note
from findphish.core.inference import Scanner
from findphish.core.results import Verdict

SEVERITY_STYLE = {"warning": "yellow", "info": "cyan"}


def render_inspection(inspection, console) -> None:
    """Show the full inspection to a person."""
    anatomy = inspection.anatomy

    console.print()
    console.print(f"  [bold]{inspection.url}[/bold]")
    console.print()

    # ---- what the link is made of
    console.print("  [bold]what is inside the link[/bold]")
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column("", style="cyan", width=22)
    table.add_column("")
    table.add_row("scheme", anatomy.scheme or "(none)")
    table.add_row("host", anatomy.host_as_written or "(none)")
    if anatomy.unicode_host and anatomy.unicode_host != anatomy.host:
        table.add_row("host in unicode", anatomy.unicode_host)
    if anatomy.uses_punycode:
        table.add_row("host in punycode", anatomy.punycode_host)
    table.add_row("domain that owns it", anatomy.registrable_domain or "(none)")
    if anatomy.subdomains:
        table.add_row("labels before it", ".".join(anatomy.subdomains))
    table.add_row("port", str(anatomy.port) if anatomy.port else "(default)")
    table.add_row("path", anatomy.path or "(none)")
    if anatomy.query_parameters:
        names = ", ".join(name for name, _ in anatomy.query_parameters)
        table.add_row("parameters", names)
    if anatomy.fragment:
        table.add_row("fragment", anatomy.fragment)
    if anatomy.user_info:
        table.add_row("name before the @", anatomy.user_info)
    console.print(table)
    console.print()

    # ---- what looks odd about it
    if inspection.findings:
        console.print("  [bold]what looks odd[/bold]")
        for finding in inspection.findings:
            style = SEVERITY_STYLE.get(finding.severity, "")
            console.print(f"    [bold]{finding.title}[/bold]")
            console.print(f"      [{style}]{finding.detail}[/{style}]")
        console.print()

    # ---- what every source had to say
    console.print("  [bold]what each check said[/bold]")
    evidence = Table(show_header=True, box=None, pad_edge=False)
    evidence.add_column("check", style="cyan")
    evidence.add_column("result")
    evidence.add_column("where it came from", style="dim")
    for item in inspection.evidence:
        detail = item.detail
        if item.freshness:
            detail = f"{detail} ({item.freshness})"
        evidence.add_row(item.check, detail, item.source)
    console.print(evidence)
    console.print()

    # ---- what the model weighed up
    if inspection.contributions:
        console.print("  [bold]what the model weighed up[/bold]")
        reasons = Table(show_header=False, box=None, pad_edge=False)
        reasons.add_column("feature", style="cyan")
        reasons.add_column("value")
        reasons.add_column("pull")
        for item in inspection.contributions:
            reasons.add_row(item["feature"], str(item["value"]),
                            f"{item['contribution']:+.3f} {item['direction']}")
        console.print(reasons)
        console.print()

    # ---- the answer
    style = "bold red" if inspection.verdict == "phishing" else (
        "bold yellow" if inspection.verdict == "suspicious" else "bold green")
    console.print(f"  [{style}]{inspection.verdict.upper()}[/{style}]")
    console.print(f"  {inspection.advice}")
    console.print(f"  [dim]{verdict_note(inspection)}[/dim]")
    console.print()


def run_inspect(url: str, settings: Settings, output_format: str = "text",
                output: str | None = None, top: int = 8) -> int:
    """Inspect one link in detail and write the answer out."""
    scanner = Scanner(settings)
    result = scanner.scan(url)

    if result.verdict is Verdict.INVALID:
        stderr_console().print(f"[red]![/red] {result.invalid_reason}")
        return 2

    inspection = inspect(result, model=scanner.model, top=top)

    if output_format == "text":
        render_inspection(inspection, stdout_console())
    elif output_format == "json":
        write_output(json.dumps(inspection.to_dict(), indent=2), output)
    elif output_format == "jsonl":
        write_output(json.dumps(inspection.to_dict()), output)
    else:
        stderr_console().print(f"[red]![/red] unknown format {output_format}")

    if result.verdict in (Verdict.PHISHING, Verdict.SUSPICIOUS):
        return 1
    return 0
