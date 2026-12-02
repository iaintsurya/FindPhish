"""Fixtures shared by the tests."""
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
