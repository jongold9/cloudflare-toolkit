from pathlib import Path

import pytest

EXAMPLE = Path(__file__).parent.parent / "examples" / "rules.yaml"
MANUAL = {"description": "made by hand", "expression": "(ip.src eq 192.0.2.1)", "action": "skip"}


def rule(ref, expression='(http.host eq "a")', action="block"):
    return f"  - {{ref: {ref}, expression: '{expression}', action: {action}}}\n"


@pytest.fixture
def rules(tmp_path):
    def write(*items):
        file = tmp_path / "rules.yaml"
        file.write_text("rules:\n" + "".join(items) if items else "rules: []\n")
        return file

    return write


def test_example_file_on_domains_with_and_without_a_ruleset(api, cft):
    empty = api.add_zone("example.com")
    used = api.add_zone("example.net", rules=[MANUAL])
    args = ["waf", "apply", "example.com", "example.net", "--rules", EXAMPLE]
    dry = cft(*args)
    assert dry.returncode == 0, dry.stderr
    assert "Dry run" in dry.stdout
    assert api.writes() == []

    assert cft(*args, "--apply").returncode == 0
    refs = ["cft_block-hidden-files", "cft_challenge-admin", "cft_challenge-no-user-agent"]
    assert [r["ref"] for r in empty["ruleset"]["rules"]] == refs
    assert empty["ruleset"]["phase"] == "http_request_firewall_custom"
    assert [r["ref"] for r in used["ruleset"]["rules"]][1:] == refs

    writes = len(api.writes())
    assert cft(*args, "--apply").stdout.count("unchanged") == 6
    assert len(api.writes()) == writes


def test_update_and_delete_leave_unmanaged_rules_alone(api, cft, rules):
    manual = [{**MANUAL, "ref": "terraform_rule"}, MANUAL]
    zone = api.add_zone("example.com", rules=manual)
    unmanaged = [dict(r) for r in zone["ruleset"]["rules"]]
    cft("waf", "apply", "example.com", "--rules", rules(rule("a"), rule("b")), "--apply")
    ids = {r["ref"]: r["id"] for r in zone["ruleset"]["rules"]}

    file = rules(rule("a", action="managed_challenge"), rule("c"))
    result = cft("waf", "apply", "example.com", "--rules", file, "--apply")
    assert "updated   rule cft_a [managed_challenge], changes action" in result.stdout
    assert "deleted   rule cft_b" in result.stdout
    assert "created   rule cft_c" in result.stdout
    live = zone["ruleset"]["rules"]
    assert live[:2] == unmanaged
    assert [r["ref"] for r in live[2:]] == ["cft_a", "cft_c"]
    assert live[2]["id"] == ids["cft_a"]

    cft("waf", "apply", "example.com", "--rules", rules(), "--apply")
    assert zone["ruleset"]["rules"] == unmanaged


def test_manual_change_of_a_managed_rule_is_reverted(api, cft, rules):
    zone = api.add_zone("example.com", rules=[])
    file = rules(rule("a"))
    cft("waf", "apply", "example.com", "--rules", file, "--apply")
    live = zone["ruleset"]["rules"][0]
    live["enabled"] = False
    response = {"status_code": 404, "content": "gone", "content_type": "text/plain"}
    live["action_parameters"] = {"response": response}
    result = cft("waf", "apply", "example.com", "--rules", file, "--apply")
    assert "changes action_parameters, enabled" in result.stdout
    live = zone["ruleset"]["rules"][0]
    assert live["enabled"] is True and "action_parameters" not in live


def test_different_order_is_reported(api, cft, rules):
    api.add_zone("example.com", rules=[])
    cft("waf", "apply", "example.com", "--rules", rules(rule("b")), "--apply")
    result = cft("waf", "apply", "example.com", "--rules", rules(rule("a"), rule("b")))
    assert "rule order differs" in result.stdout


def test_only_404_means_that_there_is_no_ruleset(api, cft):
    api.add_zone("example.com", rules=[MANUAL])
    api.fail("GET", "entrypoint", 403, body='{"success": false, "errors": []}')
    result = cft("waf", "apply", "example.com", "--rules", EXAMPLE, "--apply")
    assert result.returncode == 1
    assert api.writes() == []


@pytest.mark.parametrize(
    "text",
    [
        "",
        "rules:",
        "rules: [1]",
        "rules: [",
        "other: []",
        "rules: [{ref: a, action: block}]",
        "rules: [{ref: a, expression: x, action: blok}]",
        "rules: [{ref: a, expression: x, action: block, enabled: 'no'}]",
        "rules: [{ref: a, expression: x, action: block, enable: false}]",
        "rules: [{ref: a, expression: x, action: log}, {ref: a, expression: y, action: log}]",
    ],
)
def test_bad_rules_file_stops_before_any_request(api, cft, tmp_path, text):
    file = tmp_path / "rules.yaml"
    file.write_text(text)
    result = cft("waf", "apply", "example.com", "--rules", file, "--apply")
    assert result.returncode == 2
    assert str(file) in result.stderr
    assert api.requests == []


def test_logging_removed_from_the_file_returns_to_the_default(api, cft, rules):
    zone = api.add_zone("example.com", rules=[])
    quiet = "  - {ref: a, expression: x, action: skip, logging: {enabled: false}}\n"
    cft("waf", "apply", "example.com", "--rules", rules(quiet), "--apply")
    file = rules("  - {ref: a, expression: x, action: skip}\n")
    result = cft("waf", "apply", "example.com", "--rules", file, "--apply")
    assert "changes logging" in result.stdout
    # The API adds the default to skip rules. That is not a difference.
    zone["ruleset"]["rules"][0]["logging"] = {"enabled": True}
    assert "unchanged" in cft("waf", "apply", "example.com", "--rules", file).stdout
