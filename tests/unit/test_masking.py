from interceptor.masking import (
    MASK,
    MASK_CARD,
    is_sensitive_key,
    mask_body,
    mask_cards,
    mask_headers,
    mask_query_string,
)


def test_sensitive_keys():
    for key in (
        "password",
        "Password",
        "user_password",
        "access_token",
        "X-Api-Key",
        "Authorization",
        "Set-Cookie",
        "csrfToken",
        "passwordConfirm",
        "otp",
    ):
        assert is_sensitive_key(key), key
    for key in ("author", "username", "q", "id", "bypass", "footprint", "passenger"):
        assert not is_sensitive_key(key), key


def test_query_string_masks_secret_but_keeps_payload_bytes():
    out = mask_query_string("q=%27%20OR%201%3D1--&password=hunter2&token=abc")
    assert out == f"q=%27%20OR%201%3D1--&password={MASK}&token={MASK}"


def test_luhn_valid_card_is_masked_and_invalid_is_not():
    assert mask_cards("card 4111 1111 1111 1111 end") == f"card {MASK_CARD} end"
    assert mask_cards("order 1234567890123456") == "order 1234567890123456"
    assert mask_cards("phone 0300 1234567") == "phone 0300 1234567"


def test_json_body_masks_nested_secrets():
    body = b'{"user":"a","password":"x","profile":{"api_key":"k","name":"n"},"cards":["4111111111111111"]}'
    text, truncated = mask_body(body, "application/json", 8192)
    assert 'x"' not in text and '"k"' not in text
    assert f'"password": "{MASK}"' in text
    assert f'"api_key": "{MASK}"' in text
    assert MASK_CARD in text
    assert '"name": "n"' in text
    assert not truncated


def test_form_body_and_plain_text_fallback():
    text, _ = mask_body(b"username=bob&password=s3cret", "application/x-www-form-urlencoded", 100)
    assert text == f"username=bob&password={MASK}"
    text, _ = mask_body(b'broken {"password": "oops"', "application/json", 100)
    assert "oops" not in text and MASK in text


def test_truncation_reports_flag():
    text, truncated = mask_body(b"a" * 50, "text/plain", 10)
    assert truncated and text.startswith("a" * 10) and "truncated 40 chars" in text


def test_multipart_and_binary_not_stored():
    text, _ = mask_body(b"--b\r\nsecret", "multipart/form-data; boundary=b", 100)
    assert "secret" not in text and "not stored" in text
    text, _ = mask_body(b"\x00\x01\x02", "text/plain", 100)
    assert "binary" in text


def test_empty_body():
    assert mask_body(b"", "text/plain", 10) == ("", False)


def test_headers_masked_lowercased_and_joined():
    out = mask_headers([("Cookie", "sid=1"), ("User-Agent", "x"), ("Accept", "a"), ("accept", "b")])
    assert out == {"cookie": MASK, "user-agent": "x", "accept": "a, b"}
