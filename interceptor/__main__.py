"""Run the interceptor: python -m interceptor (configuration comes from environment variables)."""

from __future__ import annotations

import logging
import sys

import uvicorn

from .config import Settings
from .errors import ConfigError
from .proxy import create_app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        sys.exit(f"Configuration error: {exc}")
    # proxy_headers=False: uvicorn must not rewrite the client address from
    # X-Forwarded-For. The interceptor applies its own TRUSTED_PROXIES rules.
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
