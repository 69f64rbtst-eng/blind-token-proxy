import re

import pytest

from blind_token_proxy import vault
from blind_token_proxy.fpt import generate_fpt, luhn_check_digit, luhn_valid, normalize_digits


def test_phone_fpt_format_reserved_band():
    assert all(re.fullmatch(r"010-0000-\d{4}", generate_fpt("phone")) for _ in range(200))


def test_acct_fpt_reserved_prefix_000():
    assert all(re.fullmatch(r"000-\d{6}-\d{5}", generate_fpt("acct")) for _ in range(200))


def test_card_fpt_luhn_valid_and_reserved_bin():
    for _ in range(200):
        card = generate_fpt("card")
        assert re.fullmatch(r"\d{4}-\d{4}-\d{4}-\d{4}", card)
        digits = normalize_digits(card)
        assert digits.startswith("999999") and luhn_valid(digits)


def test_addr_fpt_has_invalid_postcode_and_fake_road():
    for _ in range(200):
        assert re.fullmatch(
            r"가상도 가상시 토큰로 [1-9], [1-9]\d?동 [1-9]\d{0,3}호 \(우 00000\)", generate_fpt("addr")
        )


def test_luhn_vectors():
    assert luhn_valid("4242424242424242")
    assert not luhn_valid("4242424242424241")
    assert luhn_check_digit("999999123456789") == "3"


def test_fpt_regenerates_on_alias_collision(client, monkeypatch):
    values = iter(["010-0000-1111", "010-0000-1111", "010-0000-2222"])
    monkeypatch.setattr(vault, "generate_fpt", lambda kind: next(values))
    assert client.issue("phone", mode="fpt") == "010-0000-1111"
    assert client.issue("phone", mode="fpt", value="010-9876-5432") == "010-0000-2222"


def test_fpt_unsupported_phone_rejected(client):
    r = client.try_issue("phone", mode="fpt", value="02-123-4567")
    assert (r.status_code, r.json()["error"]) == (400, "FPT_UNSUPPORTED")
    assert client.try_issue("phone", mode="opaque", value="02-123-4567").status_code == 201


def test_fpt_card_invalid_luhn_rejected(client):
    assert client.try_issue("card", mode="fpt", value="4242-4242-4242-4241").status_code == 400


def test_many_fpt_unique(client):
    aliases = {client.issue("phone", mode="fpt", value=f"010-3000-{i:04d}") for i in range(200)}
    assert len(aliases) == 200


@pytest.mark.parametrize("type_,value", [("phone", "010-0000-1234"), ("addr", "tok_addr_0123456789ab")])
def test_raw_value_shaped_like_token_rejected(client, type_, value):
    """토큰처럼 생긴 원문은 canary 와 섞이므로 받지 않는다."""
    r = client.try_issue(type_, value=value)
    assert (r.status_code, r.json()["error"]) == (400, "INVALID_VALUE")
