#!/usr/bin/env bash
# Run every attack script against one target. Usage: run_all.sh <target-url> [--i-own-this-target]
set -uo pipefail
dir="$(dirname "$0")"
for s in sqli_login sqli_union xss_probe; do bash "$dir/$s.sh" "$@"; done
