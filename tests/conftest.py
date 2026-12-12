import sys
from pathlib import Path

import pytest

from api_surveyor.httpclient import ThrottledClient

# benchmark/fakeapi.py doubles as the ephemeral API host for integration tests
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmark"))


@pytest.fixture
def client():
    """A ThrottledClient with throttle disabled, suitable for fast tests."""
    return ThrottledClient(throttle=0.0, timeout=(1, 1), max_requests=200)
