"""The errors the command line can report.

Every failure the user can cause has its own message, written in plain
words, and its own exit code so that a script can tell them apart.
"""
from __future__ import annotations

import typer


class FindPhishError(typer.Exit):
    """Base class for the errors we raise on purpose."""

    exit_code = 1

    def __init__(self, message: str, exit_code: int | None = None):
        super().__init__(exit_code if exit_code is not None else self.exit_code)
        self.message = message


class InvalidUrl(FindPhishError):
    """The link could not be used."""

    exit_code = 2


class ModelProblem(FindPhishError):
    """The model could not be used."""

    exit_code = 3


class ResourceProblem(FindPhishError):
    """A file that FindPhish needs is missing or damaged."""

    exit_code = 4


class NetworkProblem(FindPhishError):
    """Something needed the network and could not get it."""

    exit_code = 5


class FileProblem(FindPhishError):
    """A file could not be read or written."""

    exit_code = 6
