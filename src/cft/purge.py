"""Cache purge, shared by the command line and the web page."""

from urllib.parse import urlsplit

from cft.api import CfError

# Free, Pro and Business limit. Enterprise allows 500, but 100 works on every plan.
URLS_PER_REQUEST = 100


def url_host(url):
    """Validate a URL to purge and return its host name."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        host = None
    if not host or parts.scheme not in ("http", "https"):
        raise CfError("not a full URL such as https://example.com/style.css")
    if "*" in url:
        raise CfError("wildcards are not supported when purging by URL")
    return host.rstrip(".")


def purge_everything(client, zone):
    _purge(client, zone, {"purge_everything": True})


def purge_urls(client, zone, urls):
    """Purge in batches. Yields (batch, error or None), so one bad batch does not hide the rest."""
    for start in range(0, len(urls), URLS_PER_REQUEST):
        batch = urls[start : start + URLS_PER_REQUEST]
        try:
            _purge(client, zone, {"files": batch})
        except CfError as e:
            yield batch, e
        else:
            yield batch, None


def _purge(client, zone, body):
    # Purging twice gives the same result, so this POST is safe to repeat.
    client.request("POST", f"/zones/{zone['id']}/purge_cache", body=body, idempotent=True)
