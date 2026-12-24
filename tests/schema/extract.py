"""Cut the operations that cft uses out of Cloudflare's official OpenAPI schema.

python tests/schema/extract.py COMMIT    write cloudflare.json from that upstream commit
python tests/schema/extract.py --check   fail if the latest upstream schema differs from it

Texts, examples and vendor extensions are dropped, so only changes in behaviour count.
"""

import difflib
import json
import re
import sys
import urllib.request
from pathlib import Path

REPOSITORY = "https://github.com/cloudflare/api-schemas"
RAW = "https://raw.githubusercontent.com/cloudflare/api-schemas/{}/openapi.json"
OUTPUT = Path(__file__).with_name("cloudflare.json")

RULES = "/zones/{zone_id}/rulesets/{ruleset_id}/rules"
OPERATIONS = [
    ("get", "/zones"),
    ("post", "/zones/{zone_id}/purge_cache"),
    ("get", "/zones/{zone_id}/dns_records"),
    ("post", "/zones/{zone_id}/dns_records"),
    ("patch", "/zones/{zone_id}/dns_records/{dns_record_id}"),
    ("get", "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint"),
    ("post", "/zones/{zone_id}/rulesets"),
    ("post", RULES),
    ("patch", RULES + "/{rule_id}"),
    ("delete", RULES + "/{rule_id}"),
]
# The permissions in README. The full lists name every product that has rulesets.
PERMISSIONS = {
    "Zone Zone Read",
    "Cache Purge",
    "DNS Read",
    "DNS Write",
    "Zone WAF Read",
    "Zone WAF Write",
}
TEXT = {"description", "title", "summary", "example", "examples", "externalDocs"}
NAMES = {"properties", "schemas", "parameters", "responses", "requestBodies"}


def strip(node, names=False):
    """Drop texts and extensions, but not a property that happens to be called "description"."""
    if isinstance(node, list):
        return [strip(item) for item in node]
    if not isinstance(node, dict):
        return node
    return {
        key: strip(value, names=not names and key in NAMES)
        for key, value in node.items()
        if names or not (key in TEXT or key.startswith("x-"))
    }


def extract(spec):
    result = {"paths": {}, "components": {}}

    def add_references(node):
        if isinstance(node, list):
            for item in node:
                add_references(item)
        elif isinstance(node, dict):
            if isinstance(reference := node.get("$ref"), str):
                _, _, kind, name = reference.split("/")
                known = result["components"].setdefault(kind, {})
                if name not in known:
                    known[name] = strip(spec["components"][kind][name])
                    add_references(known[name])
            for value in node.values():
                add_references(value)

    for method, path in OPERATIONS:
        source = spec["paths"][path][method]
        operation = {
            key: strip(source[key], names=key == "responses")
            for key in ("parameters", "requestBody", "responses", "deprecated")
            if key in source
        }
        operation["permissions"] = sorted(PERMISSIONS & set(source.get("x-api-token-group", [])))
        result["paths"].setdefault(path, {})[method] = operation
        add_references(operation)
    return result


def download(revision):
    with urllib.request.urlopen(RAW.format(revision), timeout=120) as response:  # noqa: S310
        return json.load(response)


def lines(data):
    return json.dumps(data, indent=1, sort_keys=True).splitlines()


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r"--check|[0-9a-f]{40}", sys.argv[1]):
        sys.exit(__doc__)
    if sys.argv[1] != "--check":
        source = {"repository": REPOSITORY, "commit": sys.argv[1], "license": "BSD-3-Clause"}
        data = {"source": source, **extract(download(sys.argv[1]))}
        OUTPUT.write_text("\n".join(lines(data)) + "\n")
        return
    pinned = json.loads(OUTPUT.read_text())
    commit = pinned.pop("source")["commit"]
    try:
        latest = extract(download("main"))
    except KeyError as e:
        sys.exit(f"The latest schema no longer has {e}, which cft uses")
    diff = list(difflib.unified_diff(lines(pinned), lines(latest), commit, "main", lineterm=""))
    if diff:
        print("\n".join(diff))
        sys.exit("The API schema has changed for an operation that cft uses")
    print(f"No change since {commit}")


if __name__ == "__main__":
    main()
