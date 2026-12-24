# cloudflare-toolkit

One command, `cft`, for people who run many domains in Cloudflare: purge cache, move DNS records to another server and keep the same WAF rules everywhere. A small local web page lets colleagues purge cache without an account.

```console
$ cft dns set example.com 198.51.100.20
example.com
  update    A example.com -> 198.51.100.20 (proxied), was 192.0.2.10, not proxied
  create    CNAME www.example.com -> example.com (proxied)

1 ok, 0 failed
Dry run, nothing was changed. Add --apply to make the changes.
```

## Try it

```bash
make demo   # every command against a fake API; no Cloudflare account or token needed
```

Needs Python 3.11 or newer. If `python3` is older: `make demo PYTHON=python3.14`.

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install .
source .venv/bin/activate
read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN   # keeps the token out of the shell history
```

The token is read only from this variable. Create a scoped [API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/), limited to the zones you need:

| Command | Zone permissions |
|---|---|
| `cft purge`, `cft web` | Zone Read, Cache Purge |
| `cft dns` dry run | Zone Read, DNS Read |
| `cft dns --apply` | Zone Read, DNS Write |
| `cft waf` dry run | Zone Read, Zone WAF Read |
| `cft waf --apply` | Zone Read, Zone WAF Write |

Some Cloudflare pages call "Write" "Edit" or "Read & Write".

## Use

```bash
# Cache: everything, or only some URLs
cft purge example.com example.net
cft purge example.com --url https://www.example.com/style.css

# DNS: proxied A for the root, proxied CNAME for www
cft dns set example.com 198.51.100.20 --apply

# DNS: move A records to a new server, in the given domains or in all that the token sees
cft dns replace-ip 192.0.2.10 198.51.100.20 example.com --apply
cft dns replace-ip 192.0.2.10 198.51.100.20 --apply

# WAF: the same custom rules on many domains
cft waf apply example.com example.net --rules examples/rules.yaml --apply
```

- `dns` and `waf` print the plan and change nothing without `--apply`.
- `purge` runs at once. It changes no configuration, and the cache fills again by itself. Purging a whole busy site does send more traffic to its server for a while.
- `purge`, `dns replace-ip` and `waf apply` also take `--file domains.txt`: one domain per line, `#` starts a comment.
- Write domains before the options.
- A failing domain does not stop the others. Exit codes: 0 all good, 1 some domains failed, 2 wrong input, nothing was done.

## Web page

```bash
cft web    # http://localhost:8080
make web   # the same in Docker
```

Paste domains or URLs, press Purge, see a result for each line.

**The page has no login: whoever can open it can purge.** So it listens on 127.0.0.1. A container has to listen on all of its own addresses to be reachable, so there the port is published on the host's loopback only (`-p 127.0.0.1:8080:8080`). With `-p 8080:8080` the whole network could use it.

For colleagues on other machines, use an SSH tunnel, or a reverse proxy with TLS and a login. If the proxy passes on its own host name, start the page with `--allow-host purge.example.com`.

| Threat | Protection |
|---|---|
| Another website submits the form (CSRF) | Random form token for each start, `Origin` check |
| DNS rebinding | Only known names in the `Host` header |
| Script injection | All output is escaped; the CSP allows no scripts |
| Clickjacking | `frame-ancestors 'none'` |
| Token leak | The token is never sent to the browser or logged |

## Tests

**The tests use a fake API, not Cloudflare. On a real account only reading was checked, no writes and no purge**, see [below](#check-a-real-domain). `tests/fake_api.py` is a local HTTP server written from the official documentation. To keep it honest, every request that `cft` sends and every regular answer of the fake API is checked against [Cloudflare's official OpenAPI schema](https://github.com/cloudflare/api-schemas).

| The schema check proves | It does not prove |
|---|---|
| Paths, methods, query parameters and fields exist and have the right type | That Cloudflare accepts the values, for example a WAF expression |
| The fake API answers in the official format | That the real API follows its own schema |
| The token permissions listed above are the official ones | Limits that are missing in the schema, such as 100 URLs per purge |

- `make test`: ruff and 119 tests. They run the real command in its own process against the fake API: pagination, 429, broken connections, partial failures, dry runs that send no writes, WAF rules of others staying untouched, attacks on the web page.
- `make smoke`: builds the image, starts it read-only and without capabilities, and purges through the page.
- `make schema-drift`: compares the schema in this repository with the latest one. CI runs it every week and fails if Cloudflare has changed an operation that `cft` uses.

CI runs the first two on every pull request, the tests on Python 3.11 and 3.14.

The repository holds only the ten operations that `cft` uses, in `tests/schema/cloudflare.json` ([BSD-3-Clause](tests/schema/LICENSE), Cloudflare). `python3 tests/schema/extract.py COMMIT` updates it. The schema is not perfect, and the check deals with that openly:

- It allows unknown fields almost everywhere, so a typo would pass. The check reports them as errors.
- It requires `data` in every DNS record. The API reference shows A records without it, so this one requirement is dropped.

### Check a real domain

```bash
make live-check DOMAIN=example.com
```

This shows the dry runs of `dns` and `waf` for one of your domains and lists where the real answers differ from the schema. It cannot write: its client refuses everything but GET, and tests confirm that even `--apply` and `purge` do not get through. Use a token with only Zone Read, DNS Read and Zone WAF Read, and Cloudflare refuses writes as well. It stops with an error if `cft` would refuse the domain, for example because of an AAAA record.

Result on one real domain on December 24, 2026: `dns set` correctly refused it because of a CNAME on the root, `dns replace-ip` found nothing to change, and `waf apply` planned the three example rules. The real API does not follow its own schema everywhere. It returns `null` for the comment of some DNS records and for the owner and tenant of a zone, and has a few undocumented fields. `cft` uses none of these.

## Design decisions

- **WAF rules are marked by `ref`.** `cft` gives its rules a `ref` that starts with `cft_` and never changes or deletes others. It edits rules one by one instead of replacing the ruleset, so it cannot overwrite a rule that somebody adds at the same moment. The trade-off: an error halfway leaves a domain partly updated until the next run.
- **No policy in the code.** The rules live in a YAML file that you review like any other change. The example is neutral on purpose: keep your real networks and countries in a private repository.
- **The rules file is the full list.** A `cft_` rule that is not in the file is deleted. Use one file per domain, not two in turns.
- **`dns set` refuses instead of guessing.** With an AAAA record, a CNAME on the root, an A record on `www` or several A records, it changes nothing in that domain.
- **Creating is not retried after a timeout or a 5xx,** because the first request may have worked. The next run reads the current state and continues from there. 429 means the request was rejected, so it is retried after `Retry-After`.
- **100 URLs per purge request.** This is the current [limit](https://developers.cloudflare.com/cache/how-to/purge-cache/#availability-and-limits) on Free, Pro and Business. Enterprise allows 500, but 100 works everywhere.
- **Redirects are not followed,** because Python would send the token to the new address.
- **One dependency, PyYAML.** The HTTP client and the web server come from the standard library. Only the tests need `jsonschema`.

## Known limits

- IPv4 only. `replace-ip` changes A records, not an old address inside SPF or other TXT records.
- WAF rule order is not managed. New rules go to the end, and `cft` prints a note when the order differs from the file.
- Domains are processed one after another. Free accounts can purge a whole cache 5 times per minute after a burst of 25, so long lists take time.
- "Accepted" means that Cloudflare accepted the purge. URLs whose cache key contains headers or cookies need those values too, which `cft` does not send.
- International domains must be written in punycode.
- GitHub pauses scheduled jobs in a public repository after 60 days without activity, and the weekly schema check with them.
