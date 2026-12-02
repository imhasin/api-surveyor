import pytest

from api_surveyor.httpclient import ThrottledClient


@pytest.fixture
def client():
    """A ThrottledClient with throttle disabled, suitable for fast tests."""
    return ThrottledClient(throttle=0.0, timeout=(1, 1), max_requests=200)
