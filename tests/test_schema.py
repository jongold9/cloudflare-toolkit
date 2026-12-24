"""The schema check must notice mistakes. That cft makes none is checked by the api fixture."""

from pathlib import Path

import pytest
from schema_check import SPEC, check_request, check_response

ZONE = "/zones/" + "a" * 32
RECORDS = f"{ZONE}/dns_records"
RULES = f"{ZONE}/rulesets/{'b' * 32}/rules"
RECORD = {"type": "A", "name": "example.com", "content": "192.0.2.1", "ttl": 1, "proxied": True}
RULE = {"ref": "cft_a", "expression": "x", "action": "block", "description": "", "enabled": True}
RULESET = {
    "name": "default",
    "kind": "zone",
    "phase": "http_request_firewall_custom",
    "rules": [RULE],
}


@pytest.mark.parametrize(
    ("method", "path", "query", "body"),
    [
        ("GET", "/zones", {"page": "1", "per_page": "50"}, None),
        ("POST", RECORDS, {}, RECORD),
        ("POST", f"{ZONE}/rulesets", {}, RULESET),
        ("DELETE", f"{RULES}/{'c' * 32}", {}, None),
    ],
)
def test_correct_requests(method, path, query, body):
    assert check_request(method, path, query, body) == []


@pytest.mark.parametrize(
    ("method", "path", "query", "body", "problem"),
    [
        ("GET", "/zone", {}, None, "not in the schema"),
        ("PUT", RECORDS, {}, RECORD, "not in the schema"),
        ("GET", "/zones", {"per_page": "100"}, None, "query parameter per_page"),
        ("GET", "/zones", {"page": "x"}, None, "query parameter page"),
        ("GET", RECORDS, {"name_exact": "example.com"}, None, "query parameter name_exact"),
        ("POST", f"{ZONE}/purge_cache", {}, None, "body"),
        ("POST", f"{ZONE}/purge_cache", {}, {"purge_all": True}, "body/purge_all"),
        ("POST", f"{ZONE}/purge_cache", {}, {"files": "https://example.com/"}, "body"),
        ("POST", RECORDS, {}, {**RECORD, "content": "2001:db8::1"}, "body"),
        ("POST", RECORDS, {}, {**RECORD, "ttl": 5}, "body"),
        ("POST", RECORDS, {}, {**RECORD, "proxy": True}, "body/proxy"),
        ("POST", f"{ZONE}/rulesets", {}, {**RULESET, "phase": "firewall"}, "body/phase"),
        ("POST", f"{ZONE}/rulesets", {}, {"rules": []}, "body"),
        ("POST", f"{ZONE}/rulesets", {}, {**RULESET, "rules": [{**RULE, "on": 1}]}, "rules/0/on"),
        ("POST", RULES, {}, {**RULE, "action": "blok"}, "body"),
        ("PATCH", f"{RULES}/1", {}, RULE, "path parameter rule_id"),
        ("DELETE", f"{RULES}/{'c' * 32}", {}, {}, "body"),
    ],
)
def test_wrong_requests(method, path, query, body, problem):
    problems = check_request(method, path, query, body)
    assert any(problem in found for found in problems), problems


def test_wrong_responses():
    answer = {"success": True, "errors": [], "messages": [], "result": {"id": "a" * 32}}
    path = f"{ZONE}/purge_cache"
    assert check_response("POST", path, 200, answer) == []
    assert check_response("POST", path, 200, {**answer, "result": {}})
    assert check_response("POST", path, 200, {**answer, "more": 1})
    assert check_response("POST", path, 200, {"result": {"id": "a" * 32}})
    assert check_response("GET", "/zones", 200, {**answer, "result": [{"id": "a", "name": "b"}]})


def test_permissions_in_readme_are_the_official_ones():
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    rows = {
        "| `cft purge`, `cft web` | Zone Read, Cache Purge |": [
            ("get", "/zones", "Zone Zone Read"),
            ("post", "/zones/{zone_id}/purge_cache", "Cache Purge"),
        ],
        "| `cft dns` dry run | Zone Read, DNS Read |": [
            ("get", "/zones/{zone_id}/dns_records", "DNS Read"),
        ],
        "| `cft dns --apply` | Zone Read, DNS Write |": [
            ("get", "/zones/{zone_id}/dns_records", "DNS Write"),
            ("post", "/zones/{zone_id}/dns_records", "DNS Write"),
            ("patch", "/zones/{zone_id}/dns_records/{dns_record_id}", "DNS Write"),
        ],
        "| `cft waf` dry run | Zone Read, Zone WAF Read |": [
            ("get", "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint", "Zone WAF Read"),
        ],
        "| `cft waf --apply` | Zone Read, Zone WAF Write |": [
            (method, path, "Zone WAF Write")
            for path, operations in SPEC["paths"].items()
            for method in operations
            if "/rulesets" in path
        ],
    }
    for row, needs in rows.items():
        assert row in readme
        for method, path, permission in needs:
            assert permission in SPEC["paths"][path][method]["permissions"]
