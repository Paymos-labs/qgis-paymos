# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for hosted checkout URL builder and allowlist validator."""

from __future__ import annotations

import pytest

from paymos_payments.core.checkout import (
    build_checkout_url,
    validate_checkout_url,
    validate_invoice_id,
)
from paymos_payments.core.errors import PaymosConfigurationError


def test_build_checkout_url_valid_ids() -> None:
    assert (
        build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX")
        == "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"
    )
    assert build_checkout_url("a") == "https://checkout.paymos.io/invoice/a"
    max_id = "A" * 128
    assert build_checkout_url(max_id) == f"https://checkout.paymos.io/invoice/{max_id}"
    assert validate_invoice_id("inv_abc-123_XYZ") == "inv_abc-123_XYZ"


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "a" * 129,
        "inv 123",
        "inv/123",
        "../admin",
        "inv_123?foo=bar",
        "inv_123#frag",
        "inv_123%2f",
        "inv_123\r\n",
        "inv_123.json",
        "инвойс_1",
        None,
    ],
)
def test_build_checkout_url_rejects_invalid_ids(bad_id: object) -> None:
    with pytest.raises(PaymosConfigurationError):
        build_checkout_url(bad_id)  # type: ignore[arg-type]


def test_validate_checkout_url_allowlist_and_blocks() -> None:
    assert (
        validate_checkout_url("https://checkout.paymos.io/invoice/inv_123")
        == "https://checkout.paymos.io/invoice/inv_123"
    )
    assert (
        validate_checkout_url("https://pay.paymos.io/i/inv_123")
        == "https://pay.paymos.io/i/inv_123"
    )

    for bad_url in [
        "",
        "http://checkout.paymos.io/invoice/inv_123",
        "javascript:alert(1)",
        "https://evil.example/invoice/inv_123",
        "https://paymos.io.evil.example/invoice/inv_123",
        "https://user:pass@checkout.paymos.io/invoice/inv_123",
        "https://checkout.paymos.io:8443/invoice/inv_123",
        "https://checkout.paymos.io/",
        "https://checkout.paymos.io/invoice/inv_123?token=sk_live_secret",
        "https://checkout.paymos.io/invoice/inv_123?k=%73%6b%5f%6c%69%76%65%5fsecret",
        "https://checkout.paymos.io/invoice/inv_123%0aX-Inject:1",
        "https://checkout.paymos.io/invoice/inv_123 ",
    ]:
        with pytest.raises(PaymosConfigurationError):
            validate_checkout_url(bad_url)
