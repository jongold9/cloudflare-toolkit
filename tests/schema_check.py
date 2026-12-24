"""Compare HTTP calls with tests/schema/cloudflare.json, an extract of Cloudflare's OpenAPI schema.

Every check returns a list of problems. They name the place, but never the value found there,
because live_check.py uses this module on real data.
"""

import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator as Validator

SPEC = json.loads(Path(__file__).with_name("schema").joinpath("cloudflare.json").read_text())

# Known mistake in the schema: it requires "data" in every DNS record. Only some types, such as SRV
# and CAA, have it; the API reference shows an A record without it. If this line fails after an
# update, the schema has been corrected and the line can go.
SPEC["components"]["schemas"]["dns-records_dns-record-response"]["required"].remove("data")


def _resolve(node):
    while "$ref" in node:
        _, _, kind, name = node["$ref"].split("/")
        node = SPEC["components"][kind][name]
    return node


def _read_only(node):
    node = _resolve(node)
    return node.get("readOnly", False) or any(map(_read_only, node.get("allOf", [])))


def _convert(node, request, names=False):
    """Turn OpenAPI 3.0 into JSON Schema: "nullable", and read-only fields are not sent."""
    if isinstance(node, list):
        return [_convert(item, request) for item in node]
    if not isinstance(node, dict):
        return node
    result = {k: _convert(v, request, k == "properties" and not names) for k, v in node.items()}
    if names:
        return result
    if result.pop("nullable", False):
        result["type"] = [result["type"], "null"]
    if request and "required" in result:
        properties = node.get("properties", {})
        result["required"] = [
            name for name in node["required"] if not _read_only(properties.get(name, {}))
        ]
    return result


COMPONENTS = {
    request: {"schemas": _convert(SPEC["components"]["schemas"], request, names=True)}
    for request in (True, False)
}


def _validator(schema, request):
    return Validator(
        {**schema, "components": COMPONENTS[request]}, format_checker=Validator.FORMAT_CHECKER
    )


def _branches(schema, value, request):
    """All parts of a schema that apply to this value, with references and combinations resolved."""
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[1]
        yield from _branches(COMPONENTS[request]["schemas"][name], value, request)
        return
    yield schema
    for part in schema.get("allOf", []):
        yield from _branches(part, value, request)
    for part in [*schema.get("anyOf", []), *schema.get("oneOf", [])]:
        if _validator(part, request).is_valid(value):
            yield from _branches(part, value, request)


def _undeclared(schemas, value, request, place):
    """Fields that the schema does not know. JSON Schema accepts them, so a typo would pass."""
    parts = [part for schema in schemas for part in _branches(schema, value, request)]
    if isinstance(value, list):
        items = [part["items"] for part in parts if "items" in part]
        for number, item in enumerate(value):
            yield from _undeclared(items, item, request, f"{place}/{number}")
    elif isinstance(value, dict) and any("properties" in part for part in parts):
        for key, item in value.items():
            known = [part["properties"][key] for part in parts if key in part.get("properties", {})]
            if known:
                yield from _undeclared(known, item, request, f"{place}/{key}")
            else:
                yield f"{place}/{key}: not in the schema"


def _check_value(schema, value, request, place):
    problems = [
        f"{place}{''.join(f'/{part}' for part in error.absolute_path)}: fails {error.validator!r}"
        for error in _validator(schema, request).iter_errors(value)
    ]
    return problems + list(_undeclared([schema], value, request, place))


def _find(method, path):
    """Return the operation and its path parameters."""
    for template, operations in SPEC["paths"].items():
        pattern = re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", template)
        if method.lower() in operations and (match := re.fullmatch(pattern, path)):
            return operations[method.lower()], match.groupdict()
    return None, {}


def _from_text(schema, text):
    """Query parameters arrive as text. Convert those that should be something else."""
    if schema.get("type") in ("number", "integer", "boolean"):
        try:
            return json.loads(text)
        except ValueError:
            return text
    return text.split(",") if schema.get("type") == "array" else text


def check_request(method, path, query, body):
    operation, in_path = _find(method, path)
    if operation is None:
        return [f"{method} {path}: not in the schema"]
    problems = []
    given = {"path": in_path, "query": dict(query)}
    for parameter in map(_resolve, operation.get("parameters", [])):
        name, where = parameter["name"], parameter["in"]
        if name in given[where]:
            schema = _convert(parameter["schema"], True)
            value = _from_text(_resolve(parameter["schema"]), given[where].pop(name))
            problems += _check_value(schema, value, True, f"{where} parameter {name}")
        elif parameter.get("required"):
            problems.append(f"{where} parameter {name}: missing")
    for where, rest in given.items():
        problems += [f"{where} parameter {name}: not in the schema" for name in rest]

    if "requestBody" not in operation:
        if body is not None:
            problems.append("body: this operation has none")
    else:
        schema = _resolve(operation["requestBody"])["content"]["application/json"]["schema"]
        problems += _check_value(_convert(schema, True), body, True, "body")
    return [f"{method} {path}: {problem}" for problem in problems]


def check_response(method, path, status, answer):
    operation, _ = _find(method, path)
    if operation is None:
        return [f"{method} {path}: not in the schema"]
    response = _resolve(operation["responses"]["200" if status == 200 else "4XX"])
    schema = _convert(response["content"]["application/json"]["schema"], False)
    problems = _check_value(schema, answer, False, f"answer {status}")
    return [f"{method} {path}: {problem}" for problem in problems]
