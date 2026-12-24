"""Minimal Cloudflare API v4 client on top of the standard library."""

import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

DEFAULT_URL = "https://api.cloudflare.com/client/v4"
ATTEMPTS = 4
TIMEOUT = 30

LOOPBACK = {"127.0.0.1", "localhost"}
DOMAIN = re.compile(
    r"(?=.{1,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]"
)


class CfError(Exception):
    """A problem with one domain. The message is shown to the user."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class ConfigError(Exception):
    """A problem with the settings or the input. Nothing can run."""


@dataclass
class Change:
    """One planned step. Without a method there is nothing to send."""

    verb: str
    text: str
    method: str | None = None
    path: str = ""
    body: dict | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would send the Authorization header on to the redirect target.
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, token, base_url=DEFAULT_URL, max_wait=300):
        token = token.strip()
        # Checked here because http.client puts a malformed header value, i.e. the token, in its
        # exception text.
        if not re.fullmatch(r"[\x21-\x7e]+", token):
            raise ConfigError("CLOUDFLARE_API_TOKEN is empty or has invalid characters")
        try:
            url = urlsplit(base_url)
        except ValueError as e:
            raise ConfigError(f"CFT_API_URL is not a valid URL: {e}") from e
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in LOOPBACK):
            raise ConfigError("CFT_API_URL must use https, or http on localhost")
        self._token = token
        self._base = base_url.rstrip("/")
        self._max_wait = max_wait
        self._opener = urllib.request.build_opener(_NoRedirect)

    def request(self, method, path, params=None, body=None, idempotent=False):
        """Send one request and return the decoded response.

        429 is always retried: the request was rejected, not executed. After a 5xx or a broken
        connection the outcome is unknown, so only calls that are safe to repeat are retried.
        """
        repeatable = idempotent or method in ("GET", "PATCH")
        url = self._base + path + (f"?{urlencode(params)}" if params else "")
        for attempt in range(ATTEMPTS):
            retry_after = None
            try:
                status, headers, raw = self._send(method, url, body)
            except (OSError, http.client.HTTPException) as e:
                status = None
                reason = f"no answer from the API: {getattr(e, 'reason', None) or e}"
            else:
                if status != 429 and status < 500:
                    return self._decode(status, raw)
                reason = f"API answered HTTP {status}"
                retry_after = headers.get("Retry-After", "")

            if status != 429 and not repeatable:
                raise CfError(
                    f"{reason}. The change may or may not have been made; run the command again"
                    " to see the current state",
                    status,
                )
            wait = int(retry_after) if retry_after and retry_after.isdecimal() else 2**attempt
            if attempt == ATTEMPTS - 1:
                raise CfError(f"{reason}, gave up after {ATTEMPTS} attempts", status)
            if wait > self._max_wait:
                raise CfError(f"{reason}, try again in {wait} s", status)
            print(f"{reason}, retrying in {wait} s", file=sys.stderr)
            time.sleep(wait)

    def _send(self, method, url, body):
        request = urllib.request.Request(  # noqa: S310 - scheme is checked in __init__
            url,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "User-Agent": "cloudflare-toolkit",
            },
        )
        try:
            with self._opener.open(request, timeout=TIMEOUT) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers, e.read()

    def _decode(self, status, raw):
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise CfError(f"API answered HTTP {status} without valid JSON", status)
        # Cloudflare can answer HTTP 200 with success=false.
        if status >= 300 or data.get("success") is not True:
            raise CfError(self._error_text(data) or f"API answered HTTP {status}", status)
        return data

    def _error_text(self, data):
        # The useful part of a validation error is often only in error_chain.
        errors = []
        for error in data.get("errors") or []:
            errors += [error, *(error.get("error_chain") or [])]
        text = "; ".join(f"{e.get('message')} (code {e.get('code')})" for e in errors)
        return text.replace(self._token, "[token]")

    def list_all(self, path, params):
        items, page = [], 1
        while True:
            data = self.request("GET", path, {**params, "page": page})
            items += data["result"]
            total = (data.get("result_info") or {}).get("total_pages")
            if total is None:
                # Never act on a list that may be incomplete.
                raise CfError(f"no page count in the answer for {path}")
            if page >= total:
                return items
            page += 1

    def all_zones(self):
        return self.list_all("/zones", {"per_page": 50})

    def find_zone(self, name):
        """Return the zone with exactly this name, or None."""
        # The pattern also keeps filter operators such as "contains:" out of the query.
        if not DOMAIN.fullmatch(name):
            raise CfError("not a valid domain name (write IDN domains in punycode)")
        zones = self.list_all("/zones", {"name": name, "per_page": 50})
        zones = [z for z in zones if z["name"] == name]
        if len(zones) > 1:
            raise CfError("the token sees this domain in several accounts; use a narrower token")
        return zones[0] if zones else None

    def zone(self, name):
        zone = self.find_zone(name)
        if zone is None:
            raise CfError("no such zone, or the token has no access to it")
        return zone
