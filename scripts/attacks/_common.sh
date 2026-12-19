#!/usr/bin/env bash
# Shared helpers for the demo attack scripts. Sourced, not run directly.
#
# Every script:
#   - takes the target base URL as its first argument,
#   - refuses non-local targets unless --i-own-this-target is passed,
#   - prints exactly one result line: SUCCEEDED, BLOCKED, RATE-LIMITED, or UNEXPECTED.
# Use these only against systems you own or have written permission to test.

parse_target() {
  TARGET="${1:-}"
  OWNED="no"
  for arg in "$@"; do [ "$arg" = "--i-own-this-target" ] && OWNED="yes"; done
  if [ -z "$TARGET" ] || [ "${TARGET#--}" != "$TARGET" ]; then
    echo "usage: $0 <target-url> [--i-own-this-target]" >&2; exit 2
  fi
  TARGET="${TARGET%/}"
  host=$(printf '%s' "$TARGET" | sed -E 's#^[a-zA-Z]+://##; s#[/:?].*$##; s#^\[(.*)\]$#\1#')
  case "$host" in
    localhost|127.*|::1) ;;
    *) if [ "$OWNED" != "yes" ]; then
         echo "REFUSED: $host is not a local address. Pass --i-own-this-target only for systems you own." >&2
         exit 2
       fi ;;
  esac
}

# classify <http_code> <attack_worked: yes|no>
classify() {
  case "$1" in
    403) echo "BLOCKED (HTTP 403)" ;;
    429) echo "RATE-LIMITED (HTTP 429)" ;;
    000) echo "UNEXPECTED (no response)" ;;
    *)   if [ "$2" = "yes" ]; then echo "SUCCEEDED (HTTP $1)"; else echo "UNEXPECTED (HTTP $1, attack had no effect)"; fi ;;
  esac
}
