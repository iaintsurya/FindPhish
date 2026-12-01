"""The command that explains a verdict."""
from __future__ import annotations

import os

import typer
from rich.table import Table

from findphish.cli.errors import FileProblem, ModelProblem
from findphish.cli.output import stderr_console, stdout_console
from findphish.core.config import Settings
from findphish.core.features import FEATURE_NAMES, build_features
from findphish.core.inference import Scanner, feature_frame
from findphish.core.results import Verdict
from findphish.services.explanations import explain as make_explanation


def run_explain(url: str, settings: Settings, top: int = 5,
                output: str | None = None) -> int:
    """Explain what made the model decide what it decided about a link."""
    scanner = Scanner(settings)
    result = scanner.scan(url)
    if result.verdict is Verdict.INVALID:
        raise FileProblem(result.invalid_reason)

    working = result.redirected_to or url
    frame = feature_frame([working])
    explanation = make_explanation(scanner.model, frame, FEATURE_NAMES,
                                   output_path=output, top=top)
    if explanation.error:
        raise ModelProblem(explanation.error)

    console = stdout_console()
    console.print()
    console.print(f"  [bold]{result.display_url or result.url}[/bold]")
    console.print(f"  [dim]model score[/dim] {result.model_score:.1%}")
    console.print()
    table = Table(title="What moved the score", title_justify="left")
    table.add_column("feature", style="cyan")
    table.add_column("value")
    table.add_column("pull", justify="right")
    for item in explanation.contributions:
        direction = "towards phishing" if item.contribution > 0 else "towards safe"
        table.add_row(item.feature, str(item.value),
                      f"{item.contribution:+.3f} {direction}")
    console.print(table)
    console.print()
    console.print("  [dim]This describes what the model used, not what is really "
                  "happening on the page.[/dim]")
    console.print()

    if output:
        console = stderr_console()
        console.print(f"[dim]the chart was written to {output}[/dim]")
    return 0
