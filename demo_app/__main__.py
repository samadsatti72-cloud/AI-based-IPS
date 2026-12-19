"""Run the demo app: python -m demo_app

Binds to localhost only unless DEMO_APP_ALLOW_REMOTE=1 is set (used inside the
isolated Docker network).
"""

from __future__ import annotations

import ipaddress
import os
import sys

import uvicorn


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_bind(host: str, allow_remote: bool) -> None:
    if not is_loopback(host) and not allow_remote:
        sys.exit(
            f"Refusing to bind the vulnerable demo app to {host!r}. "
            "Set DEMO_APP_ALLOW_REMOTE=1 only inside an isolated network."
        )


def main() -> None:
    host = os.environ.get("DEMO_APP_HOST", "127.0.0.1")
    port = int(os.environ.get("DEMO_APP_PORT", "8000"))
    check_bind(host, os.environ.get("DEMO_APP_ALLOW_REMOTE") == "1")
    print("WARNING: starting a deliberately vulnerable app. Do not expose it publicly.")
    uvicorn.run("demo_app.main:app", host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
