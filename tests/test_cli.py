import json

import responses

from api_surveyor import cli
from api_surveyor.discovery import OPENAPI_CANDIDATE_PATHS

BASE = "https://target.example/"


def _register_all_404():
    for path in OPENAPI_CANDIDATE_PATHS:
        responses.add(responses.GET, BASE.rstrip("/") + path, status=404)


def test_build_parser_requires_target():
    parser = cli.build_parser()
    try:
        parser.parse_args([])
        assert False, "expected SystemExit for missing target"
    except SystemExit:
        pass


def test_header_parsing_rejects_malformed_value():
    parser = cli.build_parser()
    try:
        parser.parse_args(["https://x", "-H", "not-a-header"])
        assert False
    except SystemExit:
        pass


def test_header_parsing_accepts_colon_value():
    parser = cli.build_parser()
    args = parser.parse_args(["https://x", "-H", "Authorization: Bearer abc123"])
    assert args.header == [("Authorization", "Bearer abc123")]


def test_resolve_header_envs_reads_from_environment_not_argv(monkeypatch):
    monkeypatch.setenv("TEST_API_SURVEYOR_AUTH", "Authorization: Bearer super-secret")
    resolved = cli._resolve_header_envs(["TEST_API_SURVEYOR_AUTH"])
    assert resolved == [("Authorization", "Bearer super-secret")]


def test_resolve_header_envs_skips_missing_var(monkeypatch, capsys):
    monkeypatch.delenv("TEST_API_SURVEYOR_MISSING", raising=False)
    resolved = cli._resolve_header_envs(["TEST_API_SURVEYOR_MISSING"])
    assert resolved == []
    assert "no such environment variable" in capsys.readouterr().err


def test_resolve_header_envs_skips_malformed_value(monkeypatch, capsys):
    monkeypatch.setenv("TEST_API_SURVEYOR_BAD", "not-a-header")
    resolved = cli._resolve_header_envs(["TEST_API_SURVEYOR_BAD"])
    assert resolved == []
    assert "isn't 'Name: value'" in capsys.readouterr().err


@responses.activate
def test_main_writes_json_and_report_to_files(tmp_path, capsys):
    _register_all_404()
    json_path = tmp_path / "out.json"
    report_path = tmp_path / "out.md"

    rc = cli.main(
        [
            "target.example",
            "--no-graphql",
            "--no-fingerprint",
            "--quiet",
            "--throttle", "0",
            "--json", str(json_path),
            "--report", str(report_path),
        ]
    )
    assert rc == 0
    assert json_path.exists()
    assert report_path.exists()

    data = json.loads(json_path.read_text())
    assert data["target"] == BASE
    assert "# API surface report" in report_path.read_text()

    captured = capsys.readouterr()
    assert captured.out == ""  # --quiet + file outputs: nothing printed


@responses.activate
def test_main_defaults_to_markdown_on_stdout(capsys):
    _register_all_404()
    rc = cli.main(["target.example", "--no-graphql", "--no-fingerprint", "--quiet", "--throttle", "0"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "# API surface report" in out


@responses.activate
def test_main_json_flag_without_path_prints_to_stdout(capsys):
    _register_all_404()
    rc = cli.main(
        ["target.example", "--no-graphql", "--no-fingerprint", "--quiet", "--throttle", "0", "--json"]
    )
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["target"] == BASE


def test_main_rejects_unsafe_target_scheme(capsys):
    rc = cli.main(["file:///etc/passwd", "--quiet"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "error" in err


def test_main_rejects_malformed_target_without_traceback(capsys):
    for target in ("http://[::1", "[::1"):
        assert cli.main([target]) == 2
        err = capsys.readouterr().err
        assert "invalid target" in err
        assert "Traceback" not in err
