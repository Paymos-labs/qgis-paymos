# SPDX-License-Identifier: GPL-2.0-or-later
"""Adversarial security tests for HMAC request signing, offline webhook verification,
and linear-time O(N) secret redaction.
"""

from __future__ import annotations

import hmac
import json
import time

import pytest

from paymos_payments.core.constants import MAX_PAYMOS_UNIX_TIMESTAMP
from paymos_payments.core.errors import (
    PaymosWebhookPayloadError,
    PaymosWebhookSignatureError,
    redact_secrets,
)
from paymos_payments.core.signer import (
    build_canonical_query,
    encode_path_segment,
    normalize_raw_query,
    sha256_body_hash,
    sign_request_headers,
    validate_request_path,
)
from paymos_payments.core.webhook import (
    build_webhook_signature_header,
    parse_webhook_event,
    parse_webhook_signature_header,
    sign_webhook_payload,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)


def test_signer_never_hashes_empty_body_to_e3b0c442() -> None:
    empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    for empty in (None, "", b"", bytearray()):
        assert sha256_body_hash(empty) == ""
        assert sha256_body_hash(empty) != empty_sha256


def test_signer_rejects_crlf_nul_whitespace_and_swapped_credentials() -> None:
    # CRLF / NUL / whitespace / colon in api_key
    for bad_key in [
        "",
        "pk_test_a:b",
        "pk_test_a\r\nX-Evil: 1",
        "pk_test_a\x00b",
        " pk_test_key",
        "pk_test_key ",
        "sk_test_wrong_slot",
        "whsec_wrong_slot",
    ]:
        with pytest.raises(ValueError):
            sign_request_headers(
                api_key=bad_key,
                api_secret="sk_test_secret",
                timestamp=1700000000,
                method="GET",
                path="/v1/time",
            )

    # CRLF / NUL / whitespace / swapped prefixes in api_secret
    for bad_secret in [
        "",
        " sk_test_secret",
        "sk_test_secret\r\n",
        "sk_test_secret\x00",
        "pk_test_wrong",
        "rk_test_wrong",
        "whsec_wrong",
        "sk_invalid_secret",
    ]:
        with pytest.raises(ValueError):
            sign_request_headers(
                api_key="pk_test_key",
                api_secret=bad_secret,
                timestamp=1700000000,
                method="GET",
                path="/v1/time",
            )

    # Payout keys (rk_*) ARE valid for signing GET /v1/balances
    payout_signed = sign_request_headers(
        api_key="rk_test_payout_key",
        api_secret="sk_test_payout_secret",
        timestamp=1700000000,
        method="GET",
        path="/v1/balances",
    )
    assert payout_signed.authorization.startswith("HMAC-SHA256 rk_test_payout_key:")
    assert "sk_test_payout_secret" not in repr(payout_signed)
    assert "[REDACTED]" in repr(payout_signed)


def test_signer_rejects_path_traversal_query_injection_and_bad_timestamps() -> None:
    for bad_path in [
        "",
        "v1/invoices",
        "//evil.example/v1/invoices",
        "/v1/../admin",
        "/v1/%2e%2e/admin",
        "/v1/%2f/admin",
        "/v1/invoices?foo=bar",
        "/v1/invoices#frag",
        "/v1/invoices\\back",
        "/v1/invoices\r\nHost: evil",
        "/v1/invoices\x00",
    ]:
        with pytest.raises(ValueError):
            validate_request_path(bad_path)

    for bad_seg in ["", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a%2fb", "inv\r\n", "inv 1"]:
        with pytest.raises(ValueError):
            encode_path_segment(bad_seg)

    for bad_query in [
        "?a=1#frag",
        "?a=1\r\nX-Inject: 1",
        "?a=%00",
        "?a=%0a",
        "?a=%0D",
        "?a=%1f",
        "?a=%7f",
        "?a=%ZZ",
        "?a=1?b=2",
        "?a=1 b=2",
    ]:
        with pytest.raises(ValueError):
            normalize_raw_query(bad_query)

    for bad_ts in [True, False, -1, "01700000000", "+1700000000", "1700000000\n", MAX_PAYMOS_UNIX_TIMESTAMP + 1]:
        with pytest.raises((ValueError, TypeError)):
            sign_request_headers(
                api_key="pk_test_key",
                api_secret="sk_test_secret",
                timestamp=bad_ts,  # type: ignore[arg-type]
                method="GET",
                path="/v1/time",
            )


def test_canonical_query_sorts_keys_and_repeated_values_rfc3986() -> None:
    q = build_canonical_query({"z": "a/b c", "a": ["2", "1"], "empty": None})
    assert q == "?a=1&a=2&z=a%2Fb%20c"
    assert build_canonical_query({}) == ""
    assert build_canonical_query("") == ""
    assert build_canonical_query("?") == ""


def test_webhook_fail_closed_unknown_keys_duplicate_t_uppercase_hex_whitespace() -> None:
    secret = "whsec_strict_test"
    ts = 1700000000
    body = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    valid_sig = sign_webhook_payload(secret, ts, body)
    assert valid_sig == valid_sig.lower()

    # Exact valid header passes
    assert verify_webhook_signature(body, f"t={ts},v1={valid_sig}", secret, now_seconds=ts)

    # Fail closed on uppercase hex (even when digest otherwise matches!)
    assert parse_webhook_signature_header(f"t={ts},v1={valid_sig.upper()}") is None
    assert not verify_webhook_signature(body, f"t={ts},v1={valid_sig.upper()}", secret, now_seconds=ts)

    # Fail closed on unknown keys
    for unknown_hdr in [
        f"t={ts},v1={valid_sig},v2={valid_sig}",
        f"t={ts},foo=bar,v1={valid_sig}",
        f"t={ts},v0={valid_sig},v1={valid_sig}",
        f"T={ts},v1={valid_sig}",
        f"t={ts},V1={valid_sig}",
    ]:
        assert parse_webhook_signature_header(unknown_hdr) is None
        assert not verify_webhook_signature(body, unknown_hdr, secret, now_seconds=ts)

    # Fail closed on duplicate t=
    dup_t = f"t={ts},t={ts},v1={valid_sig}"
    assert parse_webhook_signature_header(dup_t) is None
    assert not verify_webhook_signature(body, dup_t, secret, now_seconds=ts)

    # Fail closed on ANY whitespace (leading, trailing, after comma, around '=', tab, CRLF)
    for ws_hdr in [
        f" t={ts},v1={valid_sig}",
        f"t={ts},v1={valid_sig} ",
        f"t={ts}, v1={valid_sig}",
        f"t = {ts},v1={valid_sig}",
        f"t={ts},v1= {valid_sig}",
        f"t={ts}\t,v1={valid_sig}",
        f"t={ts},v1={valid_sig}\r\nX-Evil: 1",
    ]:
        assert parse_webhook_signature_header(ws_hdr) is None
        assert not verify_webhook_signature(body, ws_hdr, secret, now_seconds=ts)

    # Fail closed on leading zero timestamp, trailing comma, missing parts
    for malformed in [
        f"t=0{ts},v1={valid_sig}",
        f"t={ts},v1={valid_sig},",
        f",t={ts},v1={valid_sig}",
        f"t={ts},,v1={valid_sig}",
        f"t={ts}",
        f"v1={valid_sig}",
        "",
        None,
    ]:
        assert not verify_webhook_signature(body, malformed, secret, now_seconds=ts)


def test_webhook_multi_secret_rotation_without_early_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    old_secret = "whsec_old_rotated"
    new_secret = "whsec_new_active"
    ts = 1700000000
    body = '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"Геоданные €99 🗺️"}}'.encode()

    # Header carries two v1 signatures (first matches old_secret, second is dummy)
    header = build_webhook_signature_header(old_secret, ts, body, secondary_secret="whsec_other")

    calls: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def spy_compare(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr("paymos_payments.core.webhook.hmac.compare_digest", spy_compare)

    res = verify_webhook_signature_detailed(
        body,
        header,
        [old_secret, new_secret, "whsec_third"],
        tolerance_seconds=300,
        now_seconds=ts + 60,
    )
    assert res.valid is True
    assert res.matched_index == 0
    assert res.matched_secret_index == 0
    # 3 secrets x 2 signatures = 6 comparisons; MUST NOT short-circuit after first match!
    assert len(calls) == 6

    # Also verify matching the second secret in rotation list works cleanly
    calls.clear()
    res2 = verify_webhook_signature_detailed(
        body,
        header,
        [new_secret, old_secret],
        tolerance_seconds=300,
        now_seconds=ts,
    )
    assert res2.valid is True
    assert res2.matched_secret_index == 1
    assert len(calls) == 4

    # Multibyte UTF-8 tamper fails closed
    tampered = body.replace("€99".encode(), "€98".encode())
    with pytest.raises(PaymosWebhookSignatureError) as exc_info:
        parse_webhook_event(tampered, header, [new_secret, old_secret], now_seconds=ts)
    assert exc_info.value.reason == "signature_mismatch"


def test_webhook_envelope_rejects_bad_json_and_oversized_occurred_at() -> None:
    secret = "whsec_env_test"
    ts = 1700000000

    bad_json = b"{not-json"
    bad_hdr = build_webhook_signature_header(secret, ts, bad_json)
    with pytest.raises(PaymosWebhookPayloadError) as err:
        parse_webhook_event(bad_json, bad_hdr, secret, now_seconds=ts)
    assert err.value.reason == "invalid_json"

    nan_body = b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":NaN}}'
    nan_hdr = build_webhook_signature_header(secret, ts, nan_body)
    with pytest.raises(PaymosWebhookPayloadError) as err2:
        parse_webhook_event(nan_body, nan_hdr, secret, now_seconds=ts)
    assert err2.value.reason == "invalid_json"

    over_body = json.dumps(
        {
            "event_id": "evt_over",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": MAX_PAYMOS_UNIX_TIMESTAMP + 1,
            "data": {},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    over_hdr = build_webhook_signature_header(secret, ts, over_body)
    with pytest.raises(PaymosWebhookPayloadError) as err3:
        parse_webhook_event(over_body, over_hdr, secret, now_seconds=ts)
    assert err3.value.reason == "invalid_payload"


def test_linear_time_secret_redaction_and_encoding_variants() -> None:
    secret = "sk_live_SuperSecretToken99"
    # Raw, JSON-escaped, Unicode-escaped, percent-encoded, and Turkish U+0130 prefix
    sample = (
        f"İ error: {secret} and \\u0073k_live_SuperSecretToken99 "
        "and %73%6b%5f%6c%69%76%65%5fSuperSecretToken99 "
        "and Authorization: HMAC-SHA256 pk_live_abc:Base64Sig=="
    )
    redacted = redact_secrets(sample, secrets=(secret,))
    assert "SuperSecretToken99" not in redacted
    assert "pk_live_abc" not in redacted
    assert "Base64Sig==" not in redacted
    assert "HMAC-SHA256 [REDACTED]" in redacted

    # 50,000 backslashes must complete in well under 1 second (zero ReDoS)
    adversarial = "\\" * 50_000 + secret
    start = time.monotonic()
    out = redact_secrets(adversarial, secrets=(secret,))
    elapsed = time.monotonic() - start
    assert secret not in out
    assert elapsed < 1.0
