"""Declarative custom WAF rules that leave everybody else's rules alone."""

import re

import yaml

from cft.api import CfError, Change, ConfigError

PHASE = "http_request_firewall_custom"
# Marks the rules this tool owns. Rules without it are never changed or deleted.
PREFIX = "cft_"
ACTIONS = {"block", "challenge", "js_challenge", "managed_challenge", "log", "skip"}
FIELDS = {
    "ref": str,
    "description": str,
    "expression": str,
    "action": str,
    "action_parameters": dict,
    "logging": dict,
    "enabled": bool,
}


def load_rules(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    # An empty list is a valid way to remove all managed rules; an empty file is a mistake.
    if not isinstance(data, dict) or set(data) != {"rules"} or not isinstance(data["rules"], list):
        raise ConfigError(f"{path}: expected one top-level key, 'rules', with a list")

    rules = []
    for number, item in enumerate(data["rules"], 1):
        try:
            rules.append(_parse(item))
        except ValueError as e:
            raise ConfigError(f"{path}: rule {number}: {e}") from e
    refs = [r["ref"] for r in rules]
    if len(set(refs)) != len(refs):
        raise ConfigError(f"{path}: every ref must be unique")
    return rules


def _parse(item):
    if not isinstance(item, dict):
        raise ValueError("expected a mapping")
    for key, value in item.items():
        if key not in FIELDS:
            raise ValueError(f"unknown field {key!r}")
        if not isinstance(value, FIELDS[key]):
            raise ValueError(f"{key} must be of type {FIELDS[key].__name__}")
    for key in ("ref", "expression", "action"):
        if not item.get(key, "").strip():
            raise ValueError(f"{key} is required")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", item["ref"]):
        raise ValueError("ref may contain only letters, digits, '_' and '-'")
    if item["action"] not in ACTIONS:
        raise ValueError(f"action must be one of {', '.join(sorted(ACTIONS))}")
    return {
        "description": "",
        "enabled": True,
        **item,
        "ref": PREFIX + item["ref"],
        # YAML block text ends with a newline that would look like a change on every run.
        "expression": item["expression"].strip(),
    }


def plan(client, zone, rules):
    base = f"/zones/{zone['id']}/rulesets"
    try:
        ruleset = client.request("GET", f"{base}/phases/{PHASE}/entrypoint")["result"]
    except CfError as e:
        if e.status != 404:
            raise
        return _create_ruleset(base, rules)

    path = f"{base}/{ruleset['id']}/rules"
    live = [r for r in ruleset.get("rules", []) if r.get("ref", "").startswith(PREFIX)]
    live_by_ref = {r["ref"]: r for r in live}
    wanted = {r["ref"]: r for r in rules}

    updates, creates, unchanged = [], [], []
    for ref, rule in wanted.items():
        old = live_by_ref.get(ref)
        if old is None:
            creates.append(Change("create", _text(rule), "POST", path, rule))
        elif changed := _changed_fields(old, rule):
            text = f"{_text(rule)}, changes {', '.join(changed)}"
            updates.append(Change("update", text, "PATCH", f"{path}/{old['id']}", rule))
        else:
            unchanged.append(Change("unchanged", _text(rule)))
    deletes = [
        Change("delete", _text(r), "DELETE", f"{path}/{r['id']}")
        for r in live
        if r["ref"] not in wanted
    ]
    # Deletes go before creates because plans limit the number of rules (5 on Free).
    changes = unchanged + updates + deletes + creates

    # New rules are appended, so they may end up in another order than in the file.
    result = [ref for ref in live_by_ref if ref in wanted]
    result += [ref for ref in wanted if ref not in live_by_ref]
    if result != list(wanted):
        changes.append(Change("note", "rule order differs from the file; fix it in the dashboard"))
    return changes


def _create_ruleset(base, rules):
    if not rules:
        return []
    names = ", ".join(r["ref"] for r in rules)
    body = {"name": "default", "kind": "zone", "phase": PHASE, "rules": rules}
    return [Change("create", f"custom ruleset with rules {names}", "POST", base, body)]


def _changed_fields(old, rule):
    # What the API uses for fields that are not in the file. It returns "logging" for skip rules.
    defaults = {
        "description": "",
        "enabled": True,
        "action_parameters": {},
        "logging": {"enabled": True},
    }
    # Besides the fields in the file, notice optional fields that were removed from it. Fields that
    # only the API returns (version, last_updated) are not drift.
    fields = sorted({*rule, "action_parameters", "logging"})
    return [f for f in fields if rule.get(f, defaults.get(f)) != old.get(f, defaults.get(f))]


def _text(rule):
    return f"rule {rule['ref']} [{rule['action']}]"
