# Attack scripts (demo and test use only)

Run only against targets you own. Every script must:
- take the target URL as its first argument,
- refuse non-local targets unless `--i-own-this-target` is passed,
- print one result line: SUCCEEDED, BLOCKED, or RATE-LIMITED.

Scripts are added during slices 0 to 6 (see docs/21-demo-guide.md).
