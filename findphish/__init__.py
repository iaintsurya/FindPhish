"""FindPhish - check a link before you click it.

The package holds three layers:

    core       the detection engine, with no dependency on the terminal
    services   the outside world: threat feeds, passive DNS, QR images
    cli        the command line interface built on top of both

The core never imports the cli, and the cli never reaches past the core
into a service directly for anything that the streamlit app also needs.
"""
from __future__ import annotations

__version__ = "1.0.0"
__all__ = ["__version__"]
