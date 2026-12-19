import pytest

from interceptor.config import Settings
from interceptor.errors import ConfigError


def test_defaults():
    s = Settings.from_env({"UPSTREAM_URL": "http://app:8000/"})
    assert s.upstream_url == "http://app:8000"
    assert s.mode == "learning" and s.port == 8080 and s.host == "127.0.0.1"


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"UPSTREAM_URL": "ftp://x"},
        {"UPSTREAM_URL": "http://x/path"},
        {"UPSTREAM_URL": "http://x", "MODE": "panic"},
        {"UPSTREAM_URL": "http://x", "TRUSTED_PROXIES": "10.0.0.0/8,banana"},
        {"UPSTREAM_URL": "http://x", "MAX_BODY_BYTES": "0"},
        {"UPSTREAM_URL": "http://x", "UPSTREAM_TIMEOUT_S": "abc"},
        {"UPSTREAM_URL": "http://x", "PORT": "70000"},
        {"UPSTREAM_URL": "http://x", "DETECTION_ENABLED": "maybe"},
    ],
)
def test_invalid_config_is_rejected(env):
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_trusted_proxies_parsed():
    s = Settings.from_env(
        {"UPSTREAM_URL": "http://x", "TRUSTED_PROXIES": "10.0.0.0/8, 192.168.1.1"}
    )
    assert s.trusted_proxies == ("10.0.0.0/8", "192.168.1.1")


def test_detection_flag():
    assert Settings.from_env({"UPSTREAM_URL": "http://x"}).detection_enabled is True
    for off in ("0", "false", "No", "OFF"):
        assert (
            Settings.from_env(
                {"UPSTREAM_URL": "http://x", "DETECTION_ENABLED": off}
            ).detection_enabled
            is False
        )
