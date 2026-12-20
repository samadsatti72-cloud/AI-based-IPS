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

# Attacks are always labeled; what happens next depends on the mode the interceptor runs in.
#   EXPECT_MODE=learning (default): attacks pass through untouched
#   EXPECT_MODE=prevent:            attacks get 403, the client is banned, unban restores access
EXPECT_MODE="${EXPECT_MODE:-learning}"
BLOCKS_CMD="${BLOCKS_CMD:-docker compose exec -T proxy python -m interceptor.blocks_cli}"
SYNC_WAIT="${SYNC_WAIT:-7}"   # BLOCK_SYNC_S (default 5) plus a little

a_before=$($EVENTS_CMD --attacks --count 2>/dev/null | tr -d '\r')
sqli_code=$(curl -s -o /dev/null -w '%{http_code}' -G --data-urlencode "q=' OR '1'='1" "$PROXY/search")
xss_code=$(curl -s -o /dev/null -w '%{http_code}' -G --data-urlencode "q=<script>alert(1)</script>" "$PROXY/search")
sleep 1
a_after=$($EVENTS_CMD --attacks --count 2>/dev/null | tr -d '\r')
want=2; [ "$EXPECT_MODE" = "prevent" ] && want=1   # after the first block the client is banned
[ -n "$a_before" ] && [ -n "$a_after" ] && [ $((a_after - a_before)) -ge $want ]; check "attack requests are recorded with an attack label" $?

if [ "$EXPECT_MODE" = "prevent" ]; then
  [ "$sqli_code" = "403" ];                                check "SQL injection is blocked (403)" $?
  benign=$(curl -s -o /dev/null -w '%{http_code}' "$PROXY/api/health")
  [ "$benign" = "403" ];                                   check "the attacking client is banned (even harmless requests get 403)" $?
  curl -fsS "$PROXY/__ips/healthz" >/dev/null;             check "health endpoint still works for a banned client" $?
  $BLOCKS_CMD unban --all >/dev/null 2>&1;                 check "ban lifted with blocks_cli" $?
  sleep "$SYNC_WAIT"
  benign=$(curl -s -o /dev/null -w '%{http_code}' "$PROXY/api/health")
  [ "$benign" = "200" ];                                   check "traffic flows again after unban" $?
else
  [ "$sqli_code" = "200" ] && [ "$xss_code" = "200" ];     check "attacks pass through (Learning mode only records them)" $?
fi

exit $fail
