"""A fake Cloudflare API over real HTTP. It covers only the endpoints and rules that cft uses.

Run it by hand with: python tests/fake_api.py [PORT]
"""

import itertools
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

TOKEN = "test-token-that-must-never-leak"
NOW = "2026-01-01T00:00:00Z"
PAGE_SIZE = 2  # far below the real one, so that nearly every list needs several pages


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.errors = [{"code": code, "message": message}]


def new_rule(rule_id, version, body):
    computed = {"id": rule_id, "version": version, "last_updated": NOW}
    return {"ref": rule_id, "enabled": True, **body, **computed}


def zone_answer(zone):
    """The fields that every zone has, although cft reads only the ID and the name."""
    return {
        "id": zone["id"],
        "name": zone["name"],
        "status": "active",
        "paused": False,
        "type": "full",
        "development_mode": 0,
        "name_servers": ["a.ns.example", "b.ns.example"],
        "original_name_servers": None,
        "original_registrar": None,
        "original_dnshost": None,
        "created_on": NOW,
        "modified_on": NOW,
        "activated_on": NOW,
        "meta": {},
        "owner": {},
        "account": {"id": "f" * 32, "name": "Example"},
        "plan": {"name": "Free Website"},
    }


class FakeApi(ThreadingHTTPServer):
    def __init__(self, port=0):
        super().__init__(("127.0.0.1", port), Handler)
        self.url = f"http://127.0.0.1:{self.server_port}/client/v4"
        self.ids = (f"{n:032x}" for n in itertools.count(1))
        self.zones = {}
        self.requests = []  # (method, path, query, body)
        self.checks = None  # (check_request, check_response) from schema_check, set by the tests
        self.problems = []  # what these checks have found
        self.faults = []  # (method, text in path, status, headers, raw body); each is used once

    def add_zone(self, name, records=(), rules=None):
        zone = {"id": next(self.ids), "name": name, "records": [], "ruleset": None}
        for kind, record_name, content, *extra in records:
            body = {"type": kind, "name": record_name, "content": content, "ttl": 300}
            self.add_record(zone, {**body, **(extra[0] if extra else {})})
        if rules is not None:
            body = {"name": "default", "kind": "zone", "phase": "http_request_firewall_custom"}
            self.create_ruleset(zone, {**body, "rules": rules})
        self.zones[name] = zone
        return zone

    def add_record(self, zone, body):
        defaults = {"ttl": 1, "proxied": False, "comment": "", "tags": [], "settings": {}}
        computed = {"proxiable": True, "created_on": NOW, "modified_on": NOW, "meta": {}}
        record = {"id": next(self.ids), **defaults, **body, **computed}
        zone["records"].append(record)
        return record

    def create_ruleset(self, zone, body):
        fields = {"id": next(self.ids), "version": "1", "last_updated": NOW, **body}
        zone["ruleset"] = {**fields, "rules": []}
        for rule in body["rules"]:
            self.add_rule(zone, rule)

    def add_rule(self, zone, rule):
        zone["ruleset"]["rules"].append(new_rule(next(self.ids), "1", rule))

    def fail(self, method, path, status, headers=None, body="{}"):
        self.faults.append((method, path, status, headers or {}, body))

    def writes(self):
        return [r for r in self.requests if r[0] != "GET"]


class Handler(BaseHTTPRequestHandler):
    def handle_request(self):
        api = self.server
        url = urlsplit(self.path)
        path = url.path.removeprefix("/client/v4")
        query = dict(parse_qsl(url.query))
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.loads(raw) if raw else None
        api.requests.append((self.command, path, query, body))
        if api.checks:
            api.problems += api.checks[0](self.command, path, query, body)

        for fault in api.faults:
            method, text, status, headers, answer = fault
            if method == self.command and text in path:
                api.faults.remove(fault)
                return self.reply(status, answer, headers) if status else self.connection.close()
        try:
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                raise ApiError(403, 9109, "Invalid access token")
            answer = {"result": self.route(path.strip("/").split("/"), query, body)}
            if isinstance(answer["result"], list):
                answer = self.paginate(answer["result"], query)
            status, answer = 200, {"success": True, "errors": [], "messages": [], **answer}
        except ApiError as e:
            status = e.status
            answer = {"success": False, "errors": e.errors, "messages": [], "result": None}
        if api.checks:
            api.problems += api.checks[1](self.command, path, status, answer)
        self.reply(status, json.dumps(answer))

    do_GET = do_POST = do_PATCH = do_DELETE = handle_request

    def reply(self, status, text, headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(text.encode())

    def paginate(self, items, query):
        page = int(query["page"])
        total = -(-len(items) // PAGE_SIZE)
        items = items[(page - 1) * PAGE_SIZE : page * PAGE_SIZE]
        return {"result": items, "result_info": {"page": page, "total_pages": total}}

    def route(self, parts, query, body):
        api = self.server
        if parts == ["zones"]:
            return [
                zone_answer(z)
                for z in api.zones.values()
                if query.get("name", z["name"]) == z["name"]
            ]
        zone = next((z for z in api.zones.values() if z["id"] == parts[1]), None)
        if zone is None:
            raise ApiError(404, 7003, "No route for the URI")
        match self.command, parts[2:]:
            case "POST", ["purge_cache"]:
                if len(body.get("files", [])) > 100:
                    raise ApiError(400, 1094, "Too many files")
                return {"id": zone["id"]}
            case method, ["dns_records", *rest]:
                return self.dns(zone, method, rest, query, body)
            case method, ["rulesets", *rest]:
                return self.rulesets(zone, method, rest, body)
        raise ApiError(404, 7003, "No route for the URI")

    def dns(self, zone, method, rest, query, body):
        records = zone["records"]
        if method == "GET":
            wanted = {k.removesuffix(".exact"): v for k, v in query.items()}
            wanted = {k: v for k, v in wanted.items() if k in ("name", "type", "content")}
            return [r for r in records if all(r[k] == v for k, v in wanted.items())]
        if method == "POST":
            return self.server.add_record(zone, body)
        record = next(r for r in records if r["id"] == rest[0])
        record.update(body)
        return record

    def rulesets(self, zone, method, rest, body):
        ruleset = zone["ruleset"]
        if method == "GET":
            if rest != ["phases", "http_request_firewall_custom", "entrypoint"]:
                raise ApiError(404, 7003, "No route for the URI")
            if ruleset is None:
                raise ApiError(404, 10003, "could not find entrypoint ruleset")
            return ruleset
        if not rest:
            self.server.create_ruleset(zone, body)
            return zone["ruleset"]
        assert rest[:2] == [ruleset["id"], "rules"]
        if method == "POST":
            self.server.add_rule(zone, body)
            return ruleset
        rule = next(r for r in ruleset["rules"] if r["id"] == rest[2])
        if method == "DELETE":
            ruleset["rules"].remove(rule)
        else:
            # The real API replaces the whole definition; only the ID survives.
            number = ruleset["rules"].index(rule)
            ruleset["rules"][number] = new_rule(rule["id"], str(int(rule["version"]) + 1), body)
        return ruleset

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    server = FakeApi(int(sys.argv[1]) if len(sys.argv) > 1 else 9000)
    server.add_zone("example.com", [("A", "example.com", "192.0.2.10")])
    server.add_zone("example.net")
    print(f"CFT_API_URL={server.url} CLOUDFLARE_API_TOKEN={TOKEN}", flush=True)
    server.serve_forever()
