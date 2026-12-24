"""Local web page for purging. No login: it must only be reachable by people who may purge."""

import base64
import hashlib
import hmac
import re
import secrets
import signal
import sys
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from cft.api import DOMAIN, LOOPBACK, CfError, ConfigError
from cft.purge import purge_everything, purge_urls, url_host

MAX_BODY = 256 * 1024
MAX_LINES = 500

STYLE = """
:root { color-scheme: light dark; }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 46rem; margin: 3rem auto; padding: 0 1rem; }
h1 { font-size: 1.5rem; }
label { display: block; margin-bottom: .5rem; }
textarea { box-sizing: border-box; width: 100%; font: 14px/1.5 ui-monospace, monospace; }
button { font: inherit; margin-top: .75rem; padding: .5rem 1.5rem; }
table { width: 100%; border-collapse: collapse; margin-top: 2rem; }
th, td { text-align: left; vertical-align: top; padding: .4rem .5rem; border-top: 1px solid #8886; }
td:first-child { overflow-wrap: anywhere; }
.failed { font-weight: bold; color: light-dark(#b00020, #ff8a80); }
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()

PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Purge cache</title>
<style>{style}</style>
<h1>Purge cache</h1>
<form method="post" action="/purge">
<input type="hidden" name="csrf" value="{csrf}">
<label for="targets">One domain or URL per line. A domain purges its whole cache,
a URL such as https://example.com/style.css purges only that file.</label>
<textarea id="targets" name="targets" rows="10" required spellcheck="false">{targets}</textarea>
<button>Purge</button>
</form>
{results}
</html>
"""


def purge_lines(client, lines):
    """Purge every line and return {line: error or None} in the original order."""
    results = dict.fromkeys(lines)
    zones = {}  # name -> zone or None, so that many URLs of one site need one lookup
    groups = {}  # zone id -> (zone, urls)

    def find(name):
        if name not in zones:
            zones[name] = client.find_zone(name)
        return zones[name]

    for line in results:
        try:
            if "/" not in line:
                # Exact match only: www.example.com must not purge all of example.com.
                zone = find(line.lower().rstrip("."))
                if zone is None:
                    raise CfError("no such domain; to purge one page, enter its full URL")
                purge_everything(client, zone)
            else:
                labels = url_host(line).split(".")
                parents = (".".join(labels[i:]) for i in range(len(labels) - 1))
                # Host names may contain labels that a zone cannot, such as my_app.
                names = filter(DOMAIN.fullmatch, parents)
                zone = next(filter(None, map(find, names)), None)
                if zone is None:
                    raise CfError("no domain found for this URL")
                groups.setdefault(zone["id"], (zone, []))[1].append(line)
        except CfError as e:
            results[line] = e
    for zone, urls in groups.values():
        for batch, error in purge_urls(client, zone, urls):
            results.update(dict.fromkeys(batch, error))
    return results


def render(csrf, targets="", results=None):
    rows = "".join(
        f"<tr><td>{escape(line)}</td>"
        + (
            f'<td class="failed">Failed: {escape(str(error))}</td></tr>'
            if error
            else "<td>OK</td></tr>"
        )
        for line, error in (results or {}).items()
    )
    table = f"<table><tr><th>Line</th><th>Result</th></tr>{rows}</table>" if rows else ""
    return PAGE.format(style=STYLE, csrf=csrf, targets=escape(targets), results=table)


class Handler(BaseHTTPRequestHandler):
    timeout = 30  # drop clients that stall
    server_version = "cft"
    sys_version = ""

    def do_GET(self):
        if not self._host_allowed():
            self._reply(403, "Unknown Host header", "text/plain")
        elif self.path != "/":
            self._reply(404, "Not found", "text/plain")
        else:
            self._reply(200, render(self.server.csrf))

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not self._host_allowed():
            return self._reply(403, "Unknown Host header", "text/plain")
        # A second barrier next to the form token. Compares host and port only, because a proxy
        # in front may add TLS.
        origin = self.headers.get("Origin")
        if origin is not None and origin.partition("://")[2] != self.headers["Host"]:
            return self._reply(403, "Cross-origin request", "text/plain")
        if self.path != "/purge":
            return self._reply(404, "Not found", "text/plain")
        if not (length.isascii() and length.isdecimal()):
            return self._reply(411, "Content-Length required", "text/plain")
        if int(length) > MAX_BODY:
            return self._reply(413, "Too much text", "text/plain")

        form = parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"))
        csrf = form.get("csrf", [""])[0]
        if not hmac.compare_digest(csrf.encode(), self.server.csrf.encode()):
            return self._reply(
                403, "The page is out of date. Reload it and try again.", "text/plain"
            )
        targets = form.get("targets", [""])[0]
        lines = [line.strip() for line in targets.splitlines() if line.strip()]
        if len(lines) > MAX_LINES:
            return self._reply(413, f"At most {MAX_LINES} lines at a time", "text/plain")
        self._reply(200, render(self.server.csrf, targets, purge_lines(self.server.client, lines)))

    def _host_allowed(self):
        # With DNS rebinding a hostile page reaches this server under its own host name, and could
        # then read the form token. The port does not matter, and Docker may map it.
        hosts = self.headers.get_all("Host", [])
        match = re.fullmatch(r"([a-z0-9._-]+)(:[0-9]+)?", hosts[0].lower()) if hosts else None
        return len(hosts) == 1 and match is not None and match[1] in self.server.allowed

    def _reply(self, status, text, kind="text/html"):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # "no-referrer" would make browsers send "Origin: null" with our own form.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; form-action 'self';"
            " base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)


def serve(client, host, port, allow_hosts):
    try:
        server = ThreadingHTTPServer((host, port), Handler)
    except (OSError, OverflowError) as e:
        raise ConfigError(f"cannot listen on {host}:{port}: {e}") from e
    server.client = client
    server.csrf = secrets.token_urlsafe(32)
    server.allowed = LOOPBACK | {name.lower() for name in allow_hosts}
    # As PID 1 in a container, Python ignores SIGTERM unless a handler is set.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"Listening on http://{host}:{server.server_port}", flush=True)
    if host not in LOOPBACK:
        print(
            "Warning: this page has no login. Anyone who can reach this address can purge.",
            file=sys.stderr,
            flush=True,
        )
    with server:
        server.serve_forever()
