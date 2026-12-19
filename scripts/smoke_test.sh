#!/usr/bin/env bash
# Quick check that the demo app and the interceptor work together.
# Defaults assume docker compose; for local runs set:
#   EVENTS_CMD="python -m interceptor.events_cli"
set -uo pipefail

PROXY="${PROXY_URL:-http://127.0.0.1:8080}"
DIRECT="${DIRECT_URL:-http://127.0.0.1:8001}"
EVENTS_CMD="${EVENTS_CMD:-docker compose exec -T proxy python -m interceptor.events_cli}"
fail=0

check() { # name, condition result
  if [ "$2" = "0" ]; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi
}

curl -fsS "$PROXY/__ips/healthz" >/dev/null;               check "interceptor healthz" $?
curl -fsS "$PROXY/__ips/readyz" >/dev/null;                check "interceptor readyz (upstream + store)" $?
curl -fsS "$DIRECT/api/health" >/dev/null;                 check "demo app reachable directly" $?

hdrs=$(curl -fsS -D - -o /dev/null "$PROXY/api/health")
echo "$hdrs" | grep -qi '^x-request-id:';                  check "response carries x-request-id" $?

body=$(curl -fsS "$PROXY/search?q=laptop")
echo "$body" | grep -q "Laptop";                           check "search works through the proxy" $?

code=$(curl -s -o /dev/null -w '%{http_code}' -d 'username=admin&password=wrong' "$PROXY/login")
[ "$code" = "401" ];                                       check "wrong login returns 401 through the proxy" $?

sleep 1
before=$($EVENTS_CMD --count 2>/dev/null | tr -d '\r')
curl -fsS "$PROXY/search?q=phone" >/dev/null
sleep 1
after=$($EVENTS_CMD --count 2>/dev/null | tr -d '\r')
[ -n "$before" ] && [ -n "$after" ] && [ "$after" -gt "$before" ]; check "new request was captured as an event" $?

# Slice 2: attacks are labeled (not blocked yet)
a_before=$($EVENTS_CMD --attacks --count 2>/dev/null | tr -d '\r')
curl -s -o /dev/null -G --data-urlencode "q=' OR '1'='1" "$PROXY/search"
curl -s -o /dev/null -G --data-urlencode "q=<script>alert(1)</script>" "$PROXY/search"
sleep 1
a_after=$($EVENTS_CMD --attacks --count 2>/dev/null | tr -d '\r')
[ -n "$a_before" ] && [ -n "$a_after" ] && [ $((a_after - a_before)) -ge 2 ]; check "SQLi and XSS requests are labeled as attacks" $?
code=$(curl -s -o /dev/null -w '%{http_code}' -G --data-urlencode "q=' OR '1'='1" "$PROXY/search")
[ "$code" = "200" ];                                       check "attacks are not blocked yet (slice 2 only detects)" $?

exit $fail
