"""The command that checks whether everything is in order.

It looks at the installation, the model, the word list, the feeds and the
optional packages. It never trains a model and never downloads a feed,
because a check that changes things is not a check.
"""
from __future__ import annotations

import importlib
import os
import sys

from rich.table import Table

from findphish.cli.output import stdout_console
from findphish.core.config import Settings, config_file_path
from findphish.core.inference import model_info
from findphish.core.resources import resource_path
from findphish.services.live_intelligence import FEEDS, feed_status

MINIMUM_PYTHON = (3, 11)


def _check_python() -> tuple[str, str]:
    version = sys.version_info
    text = f"{version.major}.{version.minor}.{version.micro}"
    if (version.major, version.minor) < MINIMUM_PYTHON:
        return "bad", f"python {text}, {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]} or newer is needed"
    return "good", f"python {text}"


def _check_package(name: str, needed_for: str) -> tuple[str, str]:
    try:
        module = importlib.import_module(name)
    except ImportError:
        return "optional", f"{name} is not installed, needed for {needed_for}"
    version = getattr(module, "__version__", "")
    return "good", f"{name} {version}".strip()


def run_doctor(settings: Settings) -> int:
    """Look over the installation and say what is wrong, if anything."""
    console = stdout_console()
    table = Table(title="FindPhish doctor", title_justify="left")
    table.add_column("check", style="cyan")
    table.add_column("state")
    table.add_column("detail")

    problems = 0

    state, detail = _check_python()
    if state == "bad":
        problems += 1
    table.add_row("python", state, detail)

    try:
        import findphish
        table.add_row("package", "good", f"findphish {findphish.__version__}")
    except ImportError:
        problems += 1
        table.add_row("package", "bad", "the findphish package cannot be imported")

    info = model_info()
    if not info.exists:
        problems += 1
        table.add_row("model", "bad", "the model file is missing")
    elif info.feature_count and info.feature_count != info.expected_features:
        problems += 1
        table.add_row("model", "bad",
                      f"the model has {info.feature_count} features but the code "
                      f"produces {info.expected_features}")
    elif info.checksum_ok is False:
        problems += 1
        table.add_row("model", "bad", "the model does not match its checksum")
    else:
        table.add_row("model", "good", f"{info.path} ({info.size} bytes)")

    wordlist = resource_path("wordlist.txt")
    if os.path.exists(wordlist):
        table.add_row("word list", "good", wordlist)
    else:
        problems += 1
        table.add_row("word list", "bad", "the word list is missing")

    for name, needed in (("cv2", "reading QR codes"),
                         ("shap", "explaining a verdict"),
                         ("matplotlib", "drawing the explanation chart")):
        state, detail = _check_package(name, needed)
        if state == "bad":
            problems += 1
        table.add_row(name, state, detail)

    for feed in FEEDS:
        status = feed_status(settings.cache_dir, feed)
        if status.state == "ready":
            table.add_row(f"feed {feed.name}", "good",
                          f"{status.entries} entries")
        else:
            table.add_row(f"feed {feed.name}", "warning",
                          f"{status.state}, {status.entries} entries")

    path = config_file_path(settings.config_dir)
    table.add_row("config file", "good" if os.path.exists(path) else "none yet", path)

    for label, directory in (("cache directory", settings.cache_dir),
                             ("config directory", settings.config_dir)):
        if os.path.isdir(directory):
            writable = os.access(directory, os.W_OK)
            table.add_row(label, "good" if writable else "bad",
                          directory if writable else f"{directory} is not writable")
            if not writable:
                problems += 1
        else:
            try:
                os.makedirs(directory, exist_ok=True)
                table.add_row(label, "good", f"{directory} (created)")
            except OSError as error:
                problems += 1
                table.add_row(label, "bad", f"{directory} could not be created: {error}")

    console.print()
    console.print(table)
    console.print()
    if problems:
        console.print(f"  [red]{problems} problem(s) found[/red]")
    else:
        console.print("  [green]everything looks in order[/green]")
    console.print()
    return 1 if problems else 0
