import responses

from api_surveyor.wordlist import check_reachability, load_wordlist

BASE = "https://target.example/"


def test_load_wordlist_skips_blanks_and_comments(tmp_path):
    f = tmp_path / "words.txt"
    f.write_text("# comment\n\n/admin\nstatus\n  /health  \n")
    entries = load_wordlist(str(f))
    assert entries == ["/admin", "/status", "/health"]


def test_load_wordlist_missing_file_returns_empty():
    assert load_wordlist("/nonexistent/path/does-not-exist.txt") == []


@responses.activate
def test_check_reachability_keeps_interesting_statuses_only(client):
    responses.add(responses.GET, BASE.rstrip("/") + "/admin", status=403)
    responses.add(responses.GET, BASE.rstrip("/") + "/health", status=200, body="ok")
    responses.add(responses.GET, BASE.rstrip("/") + "/nope", status=404)

    found = check_reachability(client, BASE, ["/admin", "/health", "/nope"])
    paths = {e.path for e in found}
    assert paths == {"/admin", "/health"}


def test_check_reachability_drops_entries_that_resolve_off_host(client):
    # a malicious/shared wordlist line shouldn't redirect the scan elsewhere
    found = check_reachability(client, BASE, ["https://attacker.example/evil"])
    assert found == []


@responses.activate
def test_check_reachability_respects_max_paths(client):
    responses.add(responses.GET, BASE.rstrip("/") + "/a", status=200, body="ok")
    responses.add(responses.GET, BASE.rstrip("/") + "/b", status=200, body="ok")
    found = check_reachability(client, BASE, ["/a", "/b"], max_paths=1)
    assert len(found) == 1
    assert found[0].path == "/a"
