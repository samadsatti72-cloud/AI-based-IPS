#!/usr/bin/env bash
# Reflected XSS probe against the demo shop search (payload must come back unescaped).
set -uo pipefail
. "$(dirname "$0")/_common.sh"
parse_target "$@"

payload='<script>alert(1)</script>'
out=$(curl -s -m 10 -w '\n%{http_code}' -G --data-urlencode "q=$payload" "$TARGET/search")
code=$(printf '%s' "$out" | tail -n1)
body=$(printf '%s' "$out" | sed '$d')
worked=no; printf '%s' "$body" | grep -qF "$payload" && worked=yes
echo "xss_probe       $(classify "$code" "$worked")"
