import argparse
import ipaddress
import os
import sys

from cft import dns, purge, waf, web
from cft.api import DEFAULT_URL, CfError, Client, ConfigError

DONE = {"create": "created", "update": "updated", "delete": "deleted"}


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except ConfigError as e:
        print(f"cft: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("cft: interrupted", file=sys.stderr)
        return 130


def _parser():
    parser = argparse.ArgumentParser(
        prog="cft",
        description="Manage many Cloudflare domains. The token comes from CLOUDFLARE_API_TOKEN.",
    )
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    domains = argparse.ArgumentParser(add_help=False)
    domains.add_argument("domains", nargs="*", metavar="DOMAIN")
    domains.add_argument("--file", help="read more domains from this file, one per line")
    apply = argparse.ArgumentParser(add_help=False)
    apply.add_argument("--apply", action="store_true", help="make the changes, not only the plan")

    p = commands.add_parser("purge", parents=[domains], help="purge cache (runs at once)")
    p.add_argument("--url", action="append", default=[], help="purge only this URL; repeatable")
    p.set_defaults(run=_purge)

    dns_commands = commands.add_parser("dns", help="change DNS records").add_subparsers(
        required=True, metavar="COMMAND"
    )
    p = dns_commands.add_parser("set", parents=[apply], help="point the root and www at an IP")
    p.add_argument("domain", metavar="DOMAIN")
    p.add_argument("ip", metavar="IP", type=ipaddress.IPv4Address)
    p.set_defaults(run=_dns_set)
    p = dns_commands.add_parser(
        "replace-ip", parents=[apply], help="move A records to another IP (default: all domains)"
    )
    p.add_argument("old", metavar="OLD", type=ipaddress.IPv4Address)
    p.add_argument("new", metavar="NEW", type=ipaddress.IPv4Address)
    p.add_argument("domains", nargs="*", metavar="DOMAIN")
    p.add_argument("--file", help="read more domains from this file, one per line")
    p.set_defaults(run=_dns_replace_ip)

    waf_commands = commands.add_parser("waf", help="manage custom WAF rules").add_subparsers(
        required=True, metavar="COMMAND"
    )
    p = waf_commands.add_parser("apply", parents=[domains, apply], help="apply rules from a file")
    p.add_argument("--rules", required=True, help="YAML file with the rules")
    p.set_defaults(run=_waf_apply)

    p = commands.add_parser("web", help="local web page for purging")
    p.add_argument(
        "--host", default="127.0.0.1", help="address to listen on (default: %(default)s)"
    )
    p.add_argument("--port", type=int, default=8080, help="default: %(default)s")
    p.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="NAME",
        help="also accept this name in the Host header; repeatable",
    )
    p.set_defaults(run=_web)
    return parser


def _client(**options):
    return Client(
        os.environ.get("CLOUDFLARE_API_TOKEN", ""),
        os.environ.get("CFT_API_URL", DEFAULT_URL),
        **options,
    )


def _domains(args):
    names = list(args.domains)
    if args.file is not None:
        try:
            with open(args.file, encoding="utf-8") as f:
                names += [line.split("#")[0] for line in f]
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError(f"cannot read {args.file}: {e}") from e
    names = [n.strip().lower().rstrip(".") for n in names]
    names = list(dict.fromkeys(n for n in names if n))
    if not names:
        raise ConfigError("no domains given")
    return names


def _for_each(names, action):
    """Run the action for every domain, whatever happens to the others."""
    failed = []
    for name in names:
        print(name)
        try:
            action(name)
        except CfError as e:
            print(f"  ERROR     {e}")
            failed.append(name)
    print(f"\n{len(names) - len(failed)} ok, {len(failed)} failed", end="")
    print(f": {', '.join(failed)}" if failed else "")
    return 1 if failed else 0


def _run_plans(client, names, plan, apply):
    def action(name):
        changes = plan(client.zone(name))
        if not changes:
            print("  nothing to change")
        for change in changes:
            if change.method and apply:
                client.request(change.method, change.path, body=change.body)
            verb = DONE.get(change.verb, change.verb) if apply else change.verb
            print(f"  {verb:<9} {change.text}")

    code = _for_each(names, action)
    if not apply:
        print("Dry run, nothing was changed. Add --apply to make the changes.")
    return code


def _purge(args):
    names = _domains(args)
    urls = _group_urls(names, args.url) if args.url else {}
    client = _client()

    def action(name):
        zone = client.zone(name)
        if not urls:
            purge.purge_everything(client, zone)
            print("  accepted  purge of the whole cache")
            return
        errors = []
        for batch, error in purge.purge_urls(client, zone, urls[name]):
            if error:
                errors.append(f"{len(batch)} URLs from {batch[0]}: {error}")
            else:
                print(f"  accepted  purge of {len(batch)} URLs")
        if errors:
            raise CfError("; ".join(errors))

    return _for_each(names, action)


def _group_urls(names, urls):
    """Assign URLs to domains. Refuses leftovers on either side.

    A domain without URLs must not silently turn into a purge of its whole cache.
    """
    groups = {name: [] for name in names}
    for url in dict.fromkeys(urls):
        try:
            host = purge.url_host(url)
        except CfError as e:
            raise ConfigError(f"{url}: {e}") from e
        owners = [n for n in names if host == n or host.endswith(f".{n}")]
        if not owners:
            raise ConfigError(f"{url} does not belong to any of the given domains")
        groups[max(owners, key=len)].append(url)
    if empty := [name for name, group in groups.items() if not group]:
        raise ConfigError(f"no --url for {', '.join(empty)}")
    return groups


def _dns_set(args):
    client = _client()
    args.domains, args.file = [args.domain], None
    return _run_plans(
        client, _domains(args), lambda zone: dns.plan_set(client, zone, str(args.ip)), args.apply
    )


def _dns_replace_ip(args):
    old, new = str(args.old), str(args.new)
    if old == new:
        raise ConfigError("OLD and NEW are the same address")
    # An empty --file is an error, not a request to change every domain.
    names = _domains(args) if args.domains or args.file is not None else None
    client = _client()
    if names is None:
        try:
            names = sorted({zone["name"] for zone in client.all_zones()})
        except CfError as e:
            raise ConfigError(f"cannot list domains: {e}") from e
        if not names:
            raise ConfigError("the token sees no domains")
    return _run_plans(
        client, names, lambda zone: dns.plan_replace_ip(client, zone, old, new), args.apply
    )


def _waf_apply(args):
    rules = waf.load_rules(args.rules)
    names = _domains(args)
    client = _client()
    return _run_plans(client, names, lambda zone: waf.plan(client, zone, rules), args.apply)


def _web(args):
    # A person is waiting for the page, so do not sit out a long rate limit.
    return web.serve(_client(max_wait=20), args.host, args.port, args.allow_host)
