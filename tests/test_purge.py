import json

import pytest


def purges(api):
    return [body for method, path, _, body in api.requests if path.endswith("/purge_cache")]


def test_whole_zone_at_once_and_from_file(api, cft, tmp_path):
    for name in ("example.com", "example.net", "example.org"):
        api.add_zone(name)
    file = tmp_path / "domains.txt"
    file.write_text("# sites\nExample.NET\n\nexample.org  # shop\nexample.com\n")
    result = cft("purge", "example.com", "--file", file)
    assert result.returncode == 0, result.stderr
    assert "3 ok, 0 failed" in result.stdout
    assert purges(api) == [{"purge_everything": True}] * 3


def test_urls_are_split_by_the_api_limit(api, cft):
    api.add_zone("example.com")
    urls = [f"https://www.example.com/{n}" for n in range(250)]
    result = cft("purge", "example.com", *[x for u in urls for x in ("--url", u)])
    assert result.returncode == 0, result.stderr
    batches = [body["files"] for body in purges(api)]
    assert [len(b) for b in batches] == [100, 100, 50]
    assert sum(batches, []) == urls


def test_failed_batch_does_not_stop_the_next_one(api, cft):
    api.add_zone("example.com")
    api.fail(
        "POST",
        "purge_cache",
        200,
        body=json.dumps({"success": False, "errors": [{"code": 1016, "message": "bad file"}]}),
    )
    urls = [f"https://example.com/{n}" for n in range(101)]
    result = cft("purge", "example.com", *[x for u in urls for x in ("--url", u)])
    assert result.returncode == 1
    assert "bad file (code 1016)" in result.stdout
    assert "purge of 1 URLs" in result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ["example.com", "example.net", "--url", "https://example.com/a"],  # nothing for .net
        ["example.com", "--url", "https://notexample.com/a"],
        ["example.com", "--url", "https://example.com/*"],
        ["example.com", "--url", "/style.css"],
        [],
    ],
)
def test_ambiguous_input_purges_nothing(api, cft, args):
    api.add_zone("example.com")
    api.add_zone("example.net")
    assert cft("purge", *args).returncode == 2
    assert api.requests == []
