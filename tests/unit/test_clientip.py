from interceptor.clientip import parse_trusted, resolve_client_ip

TRUSTED = parse_trusted(["10.0.0.0/8", "192.168.1.5"])


def test_untrusted_peer_cannot_spoof_xff():
    assert resolve_client_ip("203.0.113.9", "1.2.3.4", TRUSTED) == "203.0.113.9"


def test_trusted_peer_uses_rightmost_untrusted_hop():
    assert (
        resolve_client_ip("10.0.0.2", "9.9.9.9, 198.51.100.7, 10.0.0.3", TRUSTED) == "198.51.100.7"
    )


def test_client_spoofing_in_front_of_trusted_proxy_is_ignored():
    # attacker sent XFF=1.1.1.1; the trusted proxy appended the real address
    assert resolve_client_ip("10.0.0.2", "1.1.1.1, 203.0.113.50", TRUSTED) == "203.0.113.50"


def test_all_hops_trusted_returns_leftmost():
    assert resolve_client_ip("10.0.0.2", "10.0.0.9, 10.0.0.3", TRUSTED) == "10.0.0.9"


def test_garbage_in_chain_falls_back_to_peer():
    assert resolve_client_ip("10.0.0.2", "not-an-ip, 203.0.113.50", TRUSTED) == "10.0.0.2"


def test_missing_header_and_ipv6():
    assert resolve_client_ip("10.0.0.2", None, TRUSTED) == "10.0.0.2"
    trusted6 = parse_trusted(["fd00::/8"])
    assert resolve_client_ip("fd00::1", "2001:db8::5", trusted6) == "2001:db8::5"
