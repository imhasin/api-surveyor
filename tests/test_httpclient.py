import requests
import responses

from api_surveyor.httpclient import ThrottledClient, UnsafeUrlError, _materialize, same_host, validate_url


def test_validate_url_accepts_http_https():
    assert validate_url("http://example.com/x") == "http://example.com/x"
    assert validate_url("https://example.com/x") == "https://example.com/x"


def test_validate_url_rejects_other_schemes():
    for bad in ("file:///etc/passwd", "ftp://example.com/x", "javascript:alert(1)", "gopher://example.com", "not-a-url"):
        try:
            validate_url(bad)
            assert False, f"expected UnsafeUrlError for {bad!r}"
        except UnsafeUrlError:
            pass


def test_same_host():
    assert same_host("https://a.example.com/x", "https://a.example.com/y")
    assert not same_host("https://a.example.com/x", "https://b.example.com/x")
    assert not same_host("https://a.example.com:8443/x", "https://a.example.com/x")


@responses.activate
def test_get_follows_same_host_redirect():
    responses.add(responses.GET, "https://target.example/a", status=302, headers={"Location": "/b"})
    responses.add(responses.GET, "https://target.example/b", status=200, body="ok")

    client = ThrottledClient(throttle=0.0, max_requests=10)
    resp = client.get("https://target.example/a")
    assert resp is not None
    assert resp.status_code == 200
    assert resp.text == "ok"


@responses.activate
def test_get_refuses_cross_host_redirect_by_default():
    responses.add(
        responses.GET,
        "https://target.example/a",
        status=302,
        headers={"Location": "https://attacker.example/steal"},
    )
    client = ThrottledClient(throttle=0.0, max_requests=10)
    resp = client.get("https://target.example/a")
    assert resp is None


@responses.activate
def test_get_allows_cross_host_redirect_when_opted_in():
    responses.add(
        responses.GET,
        "https://target.example/a",
        status=302,
        headers={"Location": "https://other.example/b"},
    )
    responses.add(responses.GET, "https://other.example/b", status=200, body="ok")
    client = ThrottledClient(throttle=0.0, max_requests=10, allow_cross_host_redirects=True)
    resp = client.get("https://target.example/a")
    assert resp is not None
    assert resp.text == "ok"


@responses.activate
def test_get_enforces_response_size_cap():
    big_body = "x" * 1000
    responses.add(responses.GET, "https://target.example/big", status=200, body=big_body)
    client = ThrottledClient(throttle=0.0, max_requests=10, max_bytes=100)
    resp = client.get("https://target.example/big")
    assert resp is not None
    assert resp.truncated is True
    assert len(resp.text) <= 100


@responses.activate
def test_get_respects_max_requests_hard_cap():
    responses.add(responses.GET, "https://target.example/x", status=200, body="ok")
    client = ThrottledClient(throttle=0.0, max_requests=1)
    first = client.get("https://target.example/x")
    second = client.get("https://target.example/x")
    assert first is not None
    assert second is None


@responses.activate
def test_get_never_raises_on_connection_error():
    responses.add(responses.GET, "https://target.example/x", body=requests.exceptions.ConnectionError("boom"))
    client = ThrottledClient(throttle=0.0, max_requests=10)
    assert client.get("https://target.example/x") is None


def test_get_rejects_unsafe_scheme_without_making_a_request():
    client = ThrottledClient(throttle=0.0, max_requests=10)
    assert client.get("file:///etc/passwd") is None


class _DroppedConnectionResponse:
    """Stand-in for a requests.Response whose body read dies mid-stream."""

    status_code = 200
    headers = {"Content-Type": "text/plain"}
    encoding = "utf-8"

    def iter_content(self, chunk_size=8192):
        yield b"partial-"
        raise requests.exceptions.ConnectionError("connection reset by peer")


def test_materialize_survives_connection_drop_mid_stream():
    resp = _materialize(_DroppedConnectionResponse(), "https://target.example/x", max_bytes=1000)
    assert resp.truncated is True
    assert resp.text == "partial-"


@responses.activate
def test_cross_host_redirect_does_not_forward_credentials():
    responses.add(responses.GET, "https://target.example/a", status=302,
                  headers={"Location": "https://other.example/b"})
    responses.add(responses.GET, "https://other.example/b", status=200, body="ok")
    client = ThrottledClient(throttle=0.0, max_requests=10, allow_cross_host_redirects=True,
                             headers={"Authorization": "Bearer FAKE", "X-Api-Key": "FAKE"})
    assert client.get("https://target.example/a").text == "ok"
    first, second = (c.request.headers for c in responses.calls)
    assert first["Authorization"] == "Bearer FAKE" and first["X-Api-Key"] == "FAKE"
    assert "Authorization" not in second and "X-Api-Key" not in second
