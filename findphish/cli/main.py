"""The FindPhish command line.

The commands are grouped so that they stay easy to find:

    findphish check      check a link
    findphish qr        read a link out of a QR code picture
    findphish batch     check a file of links
    findphish explain   show why a link was judged the way it was
    findphish feeds     look after the live lists
    findphish model     describe the model
    findphish doctor    check the installation
    findphish config    show and change the settings
"""
from __future__ import annotations

import typer

from findphish import __version__
from findphish.cli.commands import batch as batch_command
from findphish.cli.commands import check as check_command
from findphish.cli.commands import config as config_command
from findphish.cli.commands import doctor as doctor_command
from findphish.cli.commands import explain as explain_command
from findphish.cli.commands import feeds as feeds_command
from findphish.cli.commands import inspect as inspect_command
from findphish.cli.commands import message as message_inspector_command
from findphish.cli.commands import model as model_command
from findphish.cli.commands import qr as qr_command
from findphish.cli.errors import FindPhishError
from findphish.cli.output import stderr_console
from findphish.core.config import Settings, build_settings

app = typer.Typer(
    name="findphish",
    help="Check a link before you click it.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)

feeds_app = typer.Typer(help="Look after the live phishing lists.", no_args_is_help=True)
model_app = typer.Typer(help="Describe the trained model.", no_args_is_help=True)
config_app = typer.Typer(help="Show and change the settings.", no_args_is_help=True)

app.add_typer(feeds_app, name="feeds")
app.add_typer(model_app, name="model")
app.add_typer(config_app, name="config")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"findphish {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: bool = typer.Option(
        False, "--version", "-V",
        help="Show the version and stop.",
        callback=_version_callback, is_eager=True),
) -> None:
    """Check a link before you click it."""


def _settings(offline: bool = False, no_live: bool = False,
              cache_dir: str | None = None, config_dir: str | None = None,
              redact: bool | None = None) -> Settings:
    """Put the settings together for a command."""
    return build_settings(config_dir=config_dir, cache_dir=cache_dir,
                           offline=True if offline else None,
                           use_live_feeds=False if no_live else None,
                           redact_urls=redact)


def _run(function, *args, **kwargs) -> None:
    """Run a command and turn its errors into tidy messages."""
    try:
        code = function(*args, **kwargs)
    except FindPhishError as error:
        console = stderr_console()
        console.print()
        console.print(f"  [red]![/red] {error.message}")
        console.print()
        raise typer.Exit(error.exit_code) from error
    raise typer.Exit(code or 0)


@app.command("check")
def check_link(
    url: str = typer.Argument(..., help="The link to check."),
    no_live: bool = typer.Option(False, "--no-live",
                                 help="Do not use the live phishing lists."),
    offline: bool = typer.Option(False, "--offline",
                                  help="Do not use the network at all."),
    explain: bool = typer.Option(False, "--explain",
                                  help="Show why the link was judged this way."),
    output_format: str = typer.Option("text", "--format",
                                       help="text, json or jsonl."),
    output: str = typer.Option(None, "--output", help="Write the result to a file."),
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
    redact: bool = typer.Option(True, "--redact/--no-redact",
                                help="Hide sensitive parts of the link."),
) -> None:
    """Check one link and say how risky it looks."""
    settings = _settings(offline=offline, no_live=no_live, cache_dir=cache_dir,
                         redact=redact)
    _run(check_command.run_check, url, settings,
         output_format=output_format, explain=explain, output=output)


@app.command("inspect")
def inspect_link(
    url: str = typer.Argument(..., help="The link to take apart."),
    output_format: str = typer.Option("text", "--format",
                                       help="text, json or jsonl."),
    output: str = typer.Option(None, "--output", help="Write the result to a file."),
    top: int = typer.Option(8, "--top", help="How many features to show."),
    no_live: bool = typer.Option(False, "--no-live",
                                 help="Do not use the live phishing lists."),
    offline: bool = typer.Option(False, "--offline",
                                  help="Do not use the network at all."),
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Take a link apart and see what is inside it.

    Shows the shape of the link, what about it looks odd, what every
    intelligence source had to say, and what the model weighed up. The
    link is never opened.
    """
    settings = _settings(offline=offline, no_live=no_live, cache_dir=cache_dir)
    _run(inspect_command.run_inspect, url, settings,
         output_format=output_format, output=output, top=top)


@app.command("message")
def message_command(
    source: str = typer.Argument(...,
                                 help="The message, or the name of a file holding it."),
    output_format: str = typer.Option("text", "--format",
                                       help="text, json or jsonl."),
    output: str = typer.Option(None, "--output", help="Write the result to a file."),
    no_live: bool = typer.Option(False, "--no-live",
                                 help="Do not use the live phishing lists."),
    offline: bool = typer.Option(False, "--offline",
                                  help="Do not use the network at all."),
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Look at the links and the wording in a message.

    Paste the message, or give the name of a file holding it. The message
    is not stored anywhere.
    """
    settings = _settings(offline=offline, no_live=no_live, cache_dir=cache_dir)
    _run(message_inspector_command.run_message, source, settings,
         output_format=output_format, output=output)


@app.command("qr")
def qr_picture_command(
    picture: str = typer.Argument(..., help="The picture holding the QR code."),
    output_format: str = typer.Option("text", "--format",
                                       help="text, json or jsonl."),
    output: str = typer.Option(None, "--output", help="Write the result to a file."),
    no_live: bool = typer.Option(False, "--no-live",
                                 help="Do not use the live phishing lists."),
    offline: bool = typer.Option(False, "--offline",
                                  help="Do not use the network at all."),
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Read a link out of a QR code picture and check it.

    The picture is only read. The link inside it is never opened.
    """
    settings = _settings(offline=offline, no_live=no_live, cache_dir=cache_dir)
    _run(qr_command.run_qr, picture, settings,
         output_format=output_format, output=output)


@app.command("batch")
def batch_command_app(
    links: str = typer.Argument(..., help="A file with one link per line."),
    output_format: str = typer.Option("text", "--format",
                                       help="text, json, jsonl or csv."),
    output: str = typer.Option(None, "--output", help="Write the results to a file."),
    no_live: bool = typer.Option(False, "--no-live",
                                 help="Do not use the live phishing lists."),
    offline: bool = typer.Option(False, "--offline",
                                  help="Do not use the network at all."),
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Check every link in a file."""
    settings = _settings(offline=offline, no_live=no_live, cache_dir=cache_dir)
    _run(batch_command.run_batch, links, settings,
         output_format=output_format, output=output)


@app.command("explain")
def explain_link(
    url: str = typer.Argument(..., help="The link to explain."),
    top: int = typer.Option(5, "--top", help="How many features to show."),
    output: str = typer.Option(None, "--output",
                                help="Write a chart of the explanation here."),
    no_live: bool = typer.Option(False, "--no-live",
                                 help="Do not use the live phishing lists."),
    offline: bool = typer.Option(False, "--offline",
                                  help="Do not use the network at all."),
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Show why a link was judged the way it was."""
    settings = _settings(offline=offline, no_live=no_live, cache_dir=cache_dir)
    _run(explain_command.run_explain, url, settings, top=top, output=output)


@feeds_app.command("status")
def feeds_status_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Show what is known about the live lists.

    Nothing is downloaded by this command.
    """
    settings = _settings(cache_dir=cache_dir)
    _run(feeds_command.run_feeds_status, settings)


@feeds_app.command("refresh")
def feeds_refresh_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Download the live lists again."""
    settings = _settings(cache_dir=cache_dir)
    _run(feeds_command.run_feeds_refresh, settings)


@model_app.command("info")
def model_info_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Show what the model is and where it came from."""
    settings = _settings(cache_dir=cache_dir)
    _run(model_command.run_model_info, settings)


@model_app.command("status")
def model_status_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
) -> None:
    """Show whether the model can be used right now."""
    settings = _settings(cache_dir=cache_dir)
    _run(model_command.run_model_status, settings)


@app.command("doctor")
def doctor_app(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
    config_dir: str = typer.Option(None, "--config-dir",
                                    help="Where the settings are kept."),
) -> None:
    """Check that everything is in order.

    Nothing is trained and nothing is downloaded.
    """
    settings = _settings(cache_dir=cache_dir, config_dir=config_dir)
    _run(doctor_command.run_doctor, settings)


@config_app.command("show")
def config_show_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
    config_dir: str = typer.Option(None, "--config-dir",
                                    help="Where the settings are kept."),
) -> None:
    """Show the settings that are in force."""
    settings = _settings(cache_dir=cache_dir, config_dir=config_dir)
    _run(config_command.run_config_show, settings)


@config_app.command("validate")
def config_validate_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
    config_dir: str = typer.Option(None, "--config-dir",
                                    help="Where the settings are kept."),
) -> None:
    """Check that the settings make sense."""
    settings = _settings(cache_dir=cache_dir, config_dir=config_dir)
    _run(config_command.run_config_validate, settings)


@app.command("init")
def init_command(
    cache_dir: str = typer.Option(None, "--cache-dir",
                                   help="Where the downloaded lists are kept."),
    config_dir: str = typer.Option(None, "--config-dir",
                                    help="Where the settings are kept."),
) -> None:
    """Write a configuration file with the current settings."""
    settings = _settings(cache_dir=cache_dir, config_dir=config_dir)
    _run(config_command.run_init, settings)
