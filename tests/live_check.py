"""Read-only check of one domain on the real API: make live-check DOMAIN=example.com

Runs the dry runs of cft with a client that cannot write, and compares every answer with
Cloudflare's schema. Differences are listed by field name only, without the values.
"""

import re
import sys
from pathlib import Path

from schema_check import check_request, check_response

from cft import cli
from cft.api import DOMAIN, CfError, Client

RULES = Path(__file__).parent.parent / "examples" / "rules.yaml"
differences = set()


class ReadOnlyClient(Client):
    # Every request of cft goes through this method, so no option or bug above it can write.
    def _send(self, method, url, body):
        if method != "GET" or body is not None:
            raise CfError(f"live-check is read-only and has refused a {method} request")
        return super()._send(method, url, body)

    def request(self, method, path, params=None, body=None, idempotent=False):
        as_text = {name: str(value) for name, value in (params or {}).items()}
        problems = check_request(method, path, as_text, body)
        data = super().request(method, path, params, body, idempotent)
        problems += check_response(method, path, 200, data)
        # One line for all items of a list, and no IDs, so that the output can be shared.
        for problem in problems:
            differences.add(re.sub(r"/\d+(?=[/:])", "/*", re.sub(r"[0-9a-f]{32}", "ID", problem)))
        return data


def main():
    if len(sys.argv) != 2 or not DOMAIN.fullmatch(sys.argv[1]):
        sys.exit("Usage: make live-check DOMAIN=example.com")
    domain = sys.argv[1]
    cli.Client = ReadOnlyClient
    failed = False
    for command in (
        ["dns", "set", domain, "192.0.2.10"],
        ["dns", "replace-ip", "192.0.2.10", "192.0.2.20", domain],
        ["waf", "apply", domain, "--rules", str(RULES)],
    ):
        print(f"\n$ cft {' '.join(command)}", flush=True)
        failed |= cli.main(command) != 0
    print(f"\nDifferences from the official schema: {len(differences) or 'none'}")
    for difference in sorted(differences):
        print(f"  {difference}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
