"""The command that reads a link out of a QR code picture."""
from __future__ import annotations

import typer

from findphish.cli.errors import FileProblem
from findphish.cli.output import render_format, render_result, stderr_console, stdout_console
from findphish.core.config import Settings
from findphish.core.inference import Scanner
from findphish.services.qr import read_qr


def run_qr(path: str, settings: Settings, output_format: str = "text",
           output: str | None = None) -> int:
    """Read a QR code and check the link inside it.

    The link is only read. It is never opened.
    """
    try:
        found = read_qr(path)
    except RuntimeError as error:
        raise FileProblem(str(error)) from error

    if not found.ok:
        raise FileProblem(found.error or "the picture could not be read")

    console = stderr_console()
    console.print(f"[dim]the QR code points to[/dim] {found.content}")

    scanner = Scanner(settings)
    result = scanner.scan(found.content)

    if output_format == "text":
        render_result(result, stdout_console())
    else:
        render_format([result], output_format, output)

    from findphish.core.results import Verdict
    if result.verdict is Verdict.INVALID:
        return 2
    if result.verdict in (Verdict.PHISHING, Verdict.SUSPICIOUS):
        return 1
    return 0
