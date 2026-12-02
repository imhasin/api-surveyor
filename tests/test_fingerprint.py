import json
import subprocess

import responses

from api_surveyor import fingerprint

BASE_URL = "https://target.example/"


@responses.activate
def test_header_fingerprint_extracts_server_and_title(client):
    body = "<html><head><title>Widget Admin</title></head><body></body></html>"
    responses.add(
        responses.GET,
        BASE_URL,
        status=200,
        body=body,
        headers={"Server": "nginx/1.18.0", "X-Powered-By": "Express"},
    )
    result = fingerprint.header_fingerprint(client, BASE_URL)
    assert result is not None
    assert result.server == "nginx/1.18.0"
    assert result.powered_by == "Express"
    assert "nginx" in result.technologies
    assert "Express (Node.js)" in result.technologies
    assert result.title == "Widget Admin"


@responses.activate
def test_header_fingerprint_handles_missing_title_and_headers(client):
    responses.add(responses.GET, BASE_URL, status=200, body="plain text, no html")
    result = fingerprint.header_fingerprint(client, BASE_URL)
    assert result is not None
    assert result.server is None
    assert result.title is None


def test_extract_title_is_bounded_and_not_regex_backtracking():
    # a pathological "almost title" body shouldn't hang - this exercises the
    # non-regex substring/slice implementation
    hostile = "<title" + "a" * 50000
    assert fingerprint._extract_title(hostile) is None  # no '>' ever found
    hostile2 = "<title>" + "b" * 50000  # never closed
    title = fingerprint._extract_title(hostile2)
    assert title is not None
    assert len(title) <= 300


def test_httpx_fingerprint_returns_none_when_binary_missing(monkeypatch):
    monkeypatch.setattr(fingerprint.shutil, "which", lambda name: None)
    assert fingerprint.httpx_fingerprint("https://target.example/") is None


def test_httpx_fingerprint_rejects_unsafe_url(monkeypatch):
    monkeypatch.setattr(fingerprint.shutil, "which", lambda name: "/usr/bin/httpx")
    assert fingerprint.httpx_fingerprint("file:///etc/passwd") is None


def test_httpx_fingerprint_parses_json_line_and_uses_argv_list(monkeypatch):
    captured = {}

    def fake_run(argv, shell, capture_output, text, timeout, check):
        captured["argv"] = argv
        captured["shell"] = shell
        line = json.dumps({"webserver": "nginx", "title": "Target", "status_code": 200, "tech": ["nginx", "PHP"]})
        return subprocess.CompletedProcess(argv, 0, stdout=line + "\n", stderr="")

    monkeypatch.setattr(fingerprint.shutil, "which", lambda name: "/usr/bin/httpx")
    monkeypatch.setattr(fingerprint.subprocess, "run", fake_run)

    result = fingerprint.httpx_fingerprint("https://target.example/")
    assert result is not None
    assert result.via == "httpx"
    assert result.server == "nginx"
    assert sorted(result.technologies) == ["PHP", "nginx"]
    assert captured["shell"] is False
    assert isinstance(captured["argv"], list)
    assert "https://target.example/" in captured["argv"]
    # no auth header ever ends up in the subprocess argv
    assert not any("Authorization" in str(a) for a in captured["argv"])


def test_httpx_fingerprint_tolerates_non_json_stdout(monkeypatch):
    def fake_run(argv, shell, capture_output, text, timeout, check):
        return subprocess.CompletedProcess(argv, 0, stdout="not json at all", stderr="")

    monkeypatch.setattr(fingerprint.shutil, "which", lambda name: "/usr/bin/httpx")
    monkeypatch.setattr(fingerprint.subprocess, "run", fake_run)
    assert fingerprint.httpx_fingerprint("https://target.example/") is None


def test_httpx_fingerprint_tolerates_timeout(monkeypatch):
    def fake_run(argv, shell, capture_output, text, timeout, check):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    monkeypatch.setattr(fingerprint.shutil, "which", lambda name: "/usr/bin/httpx")
    monkeypatch.setattr(fingerprint.subprocess, "run", fake_run)
    assert fingerprint.httpx_fingerprint("https://target.example/") is None


@responses.activate
def test_fingerprint_host_falls_back_to_headers_when_httpx_disabled(client):
    responses.add(responses.GET, BASE_URL, status=200, body="", headers={"Server": "Apache"})
    result = fingerprint.fingerprint_host(client, BASE_URL, use_httpx=False)
    assert result is not None
    assert result.via == "headers"
    assert result.server == "Apache"
