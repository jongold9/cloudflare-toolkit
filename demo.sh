#!/usr/bin/env bash
# Runs cft against the fake API from the tests. Touches no real account.
set -euo pipefail
cd "$(dirname "$0")"

python tests/fake_api.py 9000 &
trap 'kill $!' EXIT
export CFT_API_URL=http://127.0.0.1:9000/client/v4
export CLOUDFLARE_API_TOKEN=test-token-that-must-never-leak
python - <<'PY'
import socket, time
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", 9000)).close()
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("the fake API did not start")
PY

run() {
  printf '\n$ cft %s\n' "$*"
  cft "$@"
}

run dns set example.com 198.51.100.20
run dns set example.com 198.51.100.20 --apply
run dns replace-ip 198.51.100.20 203.0.113.30 --apply
run waf apply example.com example.net --rules examples/rules.yaml --apply
run waf apply example.com example.net --rules examples/rules.yaml
run purge example.com --url https://www.example.com/style.css
echo
echo "One domain fails, the other one is still purged:"
run purge missing.example example.net || echo "exit code $?"
