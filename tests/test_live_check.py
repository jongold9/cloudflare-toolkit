import subprocess
import sys
from pathlib import Path

import live_check
import pytest
from fake_api import TOKEN

from cft import cli
from cft.api import CfError

SCRIPT = Path(live_check.__file__)
IP = "192.0.2.10"


@pytest.fixture
def run(env):
    def run(*args):
        return subprocess.run(
            [sys.executable, SCRIPT, *args], capture_output=True, text=True, timeout=60, env=env
        )

    return run


def test_shows_all_plans_without_a_write(api, run):
    api.add_zone("example.com", [("A", "example.com", IP)], rules=[])
    result = run("example.com")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.count("Dry run") == 3
    assert f"update    A example.com {IP} -> 192.0.2.20" in result.stdout
    assert "create    rule cft_" in result.stdout
    assert "Differences from the official schema: none" in result.stdout
    assert TOKEN not in result.stdout + result.stderr
    assert api.requests and api.writes() == []


def test_difference_is_listed_without_values(api, run):
    zone = api.add_zone(
        "example.com", [("TXT", "example.com", "secret", {"surprise": "top-secret"})]
    )
    result = run("example.com")
    api.problems.clear()  # the difference is intended
    assert "surprise: not in the schema" in result.stdout
    assert "secret" not in result.stdout and zone["id"] not in result.stdout


@pytest.mark.parametrize("args", [[], ["--apply"], ["example.com", "--apply"], ["a b.example"]])
def test_accepts_nothing_but_a_domain(api, run, args):
    assert run(*args).returncode != 0
    assert api.requests == []


@pytest.mark.parametrize(
    "command",
    [
        ["purge", "example.com"],
        ["purge", "example.com", "--url", "https://example.com/a"],
        ["dns", "set", "example.com", "192.0.2.99", "--apply"],
        ["dns", "replace-ip", IP, "192.0.2.99", "--apply"],
        ["waf", "apply", "example.com", "--rules", str(live_check.RULES), "--apply"],
    ],
)
def test_client_cannot_write_even_when_told_to(api, env, monkeypatch, capsys, command):
    api.add_zone("example.com", [("A", "example.com", IP)], rules=[])
    for name in ("CLOUDFLARE_API_TOKEN", "CFT_API_URL"):
        monkeypatch.setenv(name, env[name])
    monkeypatch.setattr(cli, "Client", live_check.ReadOnlyClient)
    assert cli.main(command) == 1
    assert "read-only and has refused" in capsys.readouterr().out
    assert api.requests and api.writes() == []


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "get"])
def test_client_sends_only_get(api, method):
    client = live_check.ReadOnlyClient(TOKEN, api.url)
    with pytest.raises(CfError, match="read-only"):
        client.request(method, "/zones")
    with pytest.raises(CfError, match="read-only"):
        client.request("GET", "/zones", body={})
    assert api.requests == []
