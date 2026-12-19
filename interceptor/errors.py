"""Exception hierarchy (see docs/18-reliability-and-error-handling.md)."""


class IPSError(Exception):
    """Base class for all AI-IPS errors."""


class ConfigError(IPSError):
    """Invalid or missing configuration. The process refuses to start."""


class StoreError(IPSError):
    """The event store cannot be used (for example an unsupported schema version)."""
