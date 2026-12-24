#!/usr/bin/env bash
# Starts the image the way README recommends and purges through the page.
# The fake API shares the container's network, so it is on localhost for cft.
set -euo pipefail
cd "$(dirname "$0")"

IMAGE=$1
NAME=cloudflare-toolkit-smoke
export CLOUDFLARE_API_TOKEN=test-token-that-must-never-leak

cleanup() { docker rm -f "$NAME" "$NAME-api" >/dev/null 2>&1 || true; }
fail() {
  echo "FAIL: $*" >&2
  docker logs "$NAME" >&2
  exit 1
}
trap cleanup EXIT
cleanup

docker run -d --name "$NAME" -e CLOUDFLARE_API_TOKEN \
  -e CFT_API_URL=http://127.0.0.1:9000/client/v4 \
  -p 127.0.0.1::8080 --read-only --cap-drop ALL --security-opt no-new-privileges "$IMAGE" >/dev/null
docker run -d --name "$NAME-api" --network "container:$NAME" -v "$PWD/tests:/tests:ro" \
  --entrypoint python "$IMAGE" /tests/fake_api.py 9000 >/dev/null

address=$(docker port "$NAME" 8080)
page=$(curl -fsS --retry 20 --retry-delay 1 --retry-all-errors "http://$address/")
csrf=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' <<<"$page")
[ -n "$csrf" ] || fail "no form token in the page"

result=$(curl -fsS "http://$address/purge" --data-urlencode "csrf=$csrf" \
  --data-urlencode "targets=example.com")
grep -q '<td>example.com</td><td>OK</td>' <<<"$result" || fail "purge did not work: $result"

status=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "http://$address/")
[ "$status" = 403 ] || fail "foreign Host header got $status"

[ "$(docker exec "$NAME" id -u)" = 10001 ] || fail "the container runs as root"
if grep -q "$CLOUDFLARE_API_TOKEN" <<<"$(docker logs "$NAME" 2>&1)"; then
  fail "the token is in the logs"
fi

docker stop -t 5 "$NAME" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$NAME")" = 0 ] || fail "did not stop cleanly"
echo "Smoke test passed"
