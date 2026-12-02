"""Fixtures shared by the tests.

The normal test suite must never reach the network: it must not depend on
live threat feeds, RDAP, passive DNS, or arbitrary internet availability.
Importing blocknetwork below makes every attempt to open a socket fail
loudly for every test, so a network-dependent test fails explicitly instead
of passing or failing depending on what happens to be reachable.
"""
import blocknetwork  # noqa: E402,F401,I001  apply the network guard for every test
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture
def fixtures():
    """The folder holding the test pictures."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
