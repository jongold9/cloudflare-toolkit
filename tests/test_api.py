import json
import time

import pytest


def test_one_failing_domain_does_not_stop_the_rest(api, cft):
    api.add_zone("example.com")
    api.add_zone("example.org")
    result = cft("purge", "example.com", "missing.example", "bad name", "example.org")
    assert result.returncode == 1
    assert "2 ok, 2 failed: missing.example, bad name" in result.stdout
    assert len(api.writes()) == 2


def test_429_waits_as_long_as_the_api_asks(api, cft):
    api.add_zone("example.com")
    api.fail("POST", "purge_cache", 429, {"Retry-After": "2"})
    start = time.monotonic()
    result = cft("purge", "example.com")
    assert result.returncode == 0, result.stdout
    assert time.monotonic() - start >= 2
    assert "retrying in 2 s" in result.stderr
    assert len(api.writes()) == 2


def test_429_is_not_retried_forever(api, cft):
    api.add_zone("example.com")
    for _ in range(10):
        api.fail("POST", "purge_cache", 429, {"Retry-After": "0"})
    assert cft("purge", "example.com").returncode == 1
    assert len(api.writes()) == 4


def test_very_long_wait_is_an_error(api, cft):
    api.add_zone("example.com")
    api.fail("POST", "purge_cache", 429, {"Retry-After": "9999"})
    result = cft("purge", "example.com")
    assert result.returncode == 1
    assert "try again in 9999 s" in result.stdout


@pytest.mark.parametrize("status", [502, None])  # None: the connection breaks without an answer
def test_unknown_outcome_retries_reads_but_not_creates(api, cft, status):
    api.add_zone("example.com")
    api.fail("GET", "/zones", status)
    api.fail("POST", "dns_records", status)
    result = cft("dns", "set", "example.com", "192.0.2.10", "--apply")
    assert result.returncode == 1
    assert "may or may not have been made" in result.stdout
    assert len(api.writes()) == 1


def test_429_on_create_is_retried(api, cft):
    zone = api.add_zone("example.com")
    api.fail("POST", "dns_records", 429, {"Retry-After": "0"})
    assert cft("dns", "set", "example.com", "192.0.2.10", "--apply").returncode == 0
    assert len(zone["records"]) == 2


def test_success_false_with_http_200_is_an_error(api, cft):
    api.add_zone("example.com")
    error = {"code": 1004, "message": "Outer", "error_chain": [{"code": 9005, "message": "Inner"}]}
    api.fail("POST", "purge", 200, body=json.dumps({"success": False, "errors": [error]}))
    result = cft("purge", "example.com")
    assert result.returncode == 1
    assert "Outer (code 1004); Inner (code 9005)" in result.stdout


def test_answer_that_is_not_json(api, cft):
    api.add_zone("example.com")
    api.fail("POST", "purge", 200, body="<html>")
    result = cft("purge", "example.com")
    assert result.returncode == 1
    assert "without valid JSON" in result.stdout


def test_redirect_does_not_get_the_token(api, cft):
    api.add_zone("example.com")
    api.fail("GET", "/zones", 302, {"Location": f"{api.url}/stolen"})
    assert cft("purge", "example.com").returncode == 1
    assert [path for _, path, _, _ in api.requests] == ["/zones"]


@pytest.mark.parametrize("token", ["", " ", "secret\nX-Evil: 1", "se cret"])
def test_bad_token_stops_before_any_request(api, cft, token):
    result = cft("purge", "example.com", CLOUDFLARE_API_TOKEN=token)
    assert result.returncode == 2
    assert "CLOUDFLARE_API_TOKEN" in result.stderr
    assert not token.strip() or token not in result.stderr
    assert api.requests == []


def test_token_echoed_by_the_api_is_hidden(api, cft):
    from fake_api import TOKEN

    error = {"code": 1, "message": f"bad token {TOKEN}"}
    api.fail("GET", "/zones", 400, body=json.dumps({"success": False, "errors": [error]}))
    assert "bad token [token]" in cft("purge", "example.com").stdout


def test_plain_http_is_refused_except_on_localhost(cft):
    result = cft("purge", "example.com", CFT_API_URL="http://192.0.2.1/client/v4")
    assert result.returncode == 2
    assert "https" in result.stderr


def test_null_error_chain_does_not_stop_the_other_domains(api, cft):
    api.add_zone("example.com")
    api.add_zone("example.net")
    body = '{"success": false, "errors": [{"code": 1, "message": "no", "error_chain": null}]}'
    api.fail("POST", "purge", 400, body=body)
    result = cft("purge", "example.com", "example.net")
    assert "1 ok, 1 failed: example.com" in result.stdout


def test_malformed_api_url_is_a_clear_error(cft):
    assert "CFT_API_URL" in cft("purge", "example.com", CFT_API_URL="http://[::1").stderr
