"""The command that checks a link."""
from __future__ import annotations

import typer

from findphish.cli.output import render_result, stderr_console, stdout_console
from findphish.core.config import Settings
from findphish.core.inference import Scanner
from findphish.core.results import Verdict


def run_check(url: str, settings: Settings, output_format: str = "text",
              explain: bool = False, output: str | None = None,
              explanation_output: str | None = None) -> int:
    """Check one link and write the answer out.

    Returns the exit code: 0 when the link looks safe, 1 when it looks
    suspicious or is phishing, and 2 when the link could not be checked.
    """
    scanner = Scanner(settings)
    result = scanner.scan(url)

    explanation = None
    if explain and result.verdict is not Verdict.INVALID:
        from findphish.core.features import FEATURE_NAMES, build_features
        from findphish.core.inference import feature_frame
        from findphish.services.explanations import explain as make_explanation

        working = result.redirected_to or url
        try:
            frame = feature_frame([working])
            explanation = make_explanation(scanner.model, frame, FEATURE_NAMES,
                                           output_path=explanation_output)
        except Exception as error:
            stderr_console().print(f"[yellow]the explanation could not be made: {error}[/yellow]")

    if output_format == "text":
        console = stdout_console()
        render_result(result, console, explain=explain, explanation=explanation)
    else:
        from findphish.cli.output import render_format
        if explanation is not None and getattr(explanation, "contributions", None):
            payload = result.to_dict()
            payload["explanation"] = explanation.to_dict()
            result.stages.append(payload["explanation"]) if False else None
        render_format([result], output_format, output)

    if result.verdict is Verdict.INVALID:
        return 2
    if result.verdict in (Verdict.PHISHING, Verdict.SUSPICIOUS):
        return 1
    return 0
