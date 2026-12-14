# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardened HTTPS client tests: anti-SSRF, TLS 1.2+, NoRedirectHandler (3xx),
4 MiB streaming response cap, Accept-Encoding: identity, secret redaction,
retry policy, and all 6 canonical Paymos Merchant API v1 routes.
"""

from __future__ import annotations

import email.message
import io
import json
import ssl
import urllib.error
import urllib.request
import urllib.response
from collections.abc import Callable
from typing import Any

import pytest

from paymos_payments.core.client import (
    PaymosClient,
    build_ssl_context,
    is_valid_base_url,
    normalize_base_url,
)
from paymos_payments.core.constants import MAX_RESPONSE_BYTES
from paymos_payments.core.errors import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
)


class _FakeHTTPSHandler(urllib.request.HTTPSHandler):
    """Test-only HTTPSHandler intercepting https:// requests while keeping
    ProxyHandler({}) and NoRedirectHandler active inside PaymosClient._opener.
    """

    def __init__(
        self,
        responder: Callable[[urllib.request.Request], tuple[int, dict[str, str], bytes]],
    ) -> None:
        super().__init__()
        self._responder = responder
        self.recorded_requests: list[urllib.request.Request] = []

    def https_open(self, req: urllib.request.Request) -> Any:
        self.recorded_requests.append(req)
        status, headers, body = self._responder(req)
        msg = email.message.Message()
        for k, v in headers.items():
            msg[k] = v
        stream = io.BytesIO(body)
        resp = urllib.response.addinfourl(stream, msg, req.full_url, code=status)
        resp.msg = f"HTTP {status}"  # type: ignore[attr-defined]
        return resp


def test_anti_ssrf_and_strict_https_only_base_url() -> None:
    assert is_valid_base_url("https://api.paymos.io") is True
    assert normalize_base_url("https://api.paymos.io/") == "https://api.paymos.io"

    for bad_url in [
        "",
        "http://api.paymos.io",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "https://localhost",
        "https://127.0.0.1",
        "https://127.0.0.1:8443",
        "https://[::1]",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://[fe80::1]",
        "https://metadata.google.internal",
        "https://service.local",
        "https://db.internal",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?x=1",
        "https://api.paymos.io#frag",
        "https://0x7f000001",
        "https://api.paymos.io\\evil",
        "https://api.paymos.io\r\n",
    ]:
        assert is_valid_base_url(bad_url) is False, f"Expected rejection for {bad_url!r}"
        with pytest.raises(PaymosConfigurationError):
            PaymosClient("pk_test_key", "sk_test_secret", base_url=bad_url)


def test_ssl_context_enforces_tls_1_2_and_cert_verification() -> None:
    ctx = build_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    if hasattr(ssl, "TLSVersion"):
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_client_credential_validation_and_repr_redaction() -> None:
    client = PaymosClient("pk_test_1234567890", "sk_test_SuperSecretValue")
    assert client.key_type == "payment"
    assert client.environment == "test"
    assert client.is_sandbox is True
    assert "SuperSecretValue" not in repr(client)
    assert "SuperSecretValue" not in str(client)
    assert "[REDACTED]" in repr(client)

    payout_client = PaymosClient("rk_live_9876543210", "sk_live_LivePayoutSecret")
    assert payout_client.key_type == "payout"
    assert payout_client.environment == "live"
    assert payout_client.is_sandbox is False

    # Mismatched test vs live environment rejected fail-closed
    with pytest.raises(PaymosConfigurationError, match="environment"):
        PaymosClient("pk_live_abc", "sk_test_abc")
    with pytest.raises(PaymosConfigurationError, match="environment"):
        PaymosClient("rk_test_abc", "sk_live_abc")

    # Swapped prefixes rejected fail-closed
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("sk_test_abc", "sk_test_abc")
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_abc", "whsec_abc")


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_no_redirect_handler_rejects_3xx_fail_closed_without_retry(status_code: int) -> None:
    handler = _FakeHTTPSHandler(
        lambda req: (
            status_code,
            {"Location": "https://evil.example/steal-auth"},
            b"",
        )
    )
    client = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=handler,
        clock=lambda: 1700000000.0,
        sleep=lambda _: None,
    )
    with pytest.raises(PaymosRedirectError) as exc_info:
        client.get_time()
    assert exc_info.value.status == status_code
    # Must NEVER follow redirect and NEVER retry 3xx!
    assert len(handler.recorded_requests) == 1


def test_redirect_with_malformed_ipv6_location_raises_redirect_error_not_value_error() -> None:
    handler = _FakeHTTPSHandler(
        lambda req: (
            302,
            {"Location": "https://[invalid-ipv6"},
            b"",
        )
    )
    client = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=handler,
        clock=lambda: 1700000000.0,
        sleep=lambda _: None,
    )
    with pytest.raises(PaymosRedirectError) as exc_info:
        client.get_time()
    assert exc_info.value.status == 302
    assert len(handler.recorded_requests) == 1


def test_4mib_response_cap_enforced_by_content_length_and_streaming() -> None:
    # 1. Content-Length pre-check rejects > 4 MiB immediately
    oversized_len = MAX_RESPONSE_BYTES + 1
    handler_cl = _FakeHTTPSHandler(
        lambda req: (200, {"Content-Length": str(oversized_len)}, b"{}")
    )
    client_cl = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=handler_cl,
        clock=lambda: 1700000000.0,
    )
    with pytest.raises(PaymosResponseTooLargeError):
        client_cl.get_time()
    assert len(handler_cl.recorded_requests) == 1

    # 2. Streaming body without Content-Length rejects > max_response_bytes
    handler_stream = _FakeHTTPSHandler(
        lambda req: (200, {}, b"x" * 2049)
    )
    client_stream = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_response_bytes=2048,
        https_handler=handler_stream,
        clock=lambda: 1700000000.0,
    )
    with pytest.raises(PaymosResponseTooLargeError):
        client_stream.get_time()
    assert len(handler_stream.recorded_requests) == 1

    # 3. Cannot configure max_response_bytes above 4 MiB hard cap
    with pytest.raises(PaymosConfigurationError):
        PaymosClient(
            "pk_test_key",
            "sk_test_secret",
            max_response_bytes=MAX_RESPONSE_BYTES + 1,
        )


def test_canonical_routes_wire_headers_and_signing() -> None:
    captured: list[dict[str, Any]] = []

    def responder(req: urllib.request.Request) -> tuple[int, dict[str, str], bytes]:
        headers_lower = {k.lower(): v for k, v in req.header_items()}
        captured.append(
            {
                "method": req.get_method(),
                "url": req.full_url,
                "headers": headers_lower,
                "body": req.data,
            }
        )
        if req.full_url.endswith("/v1/time"):
            return 200, {"Content-Type": "application/json"}, b'{"server_time":1700000000}'
        if req.full_url.endswith("/v1/invoices") and req.get_method() == "POST":
            return (
                201,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "invoice_id": "inv_gis_001",
                        "project_id": "prj_1",
                        "status": "awaiting_client",
                        "is_test": True,
                    }
                ).encode(),
            )
        if "/v1/invoices?" in req.full_url and req.get_method() == "GET":
            return 200, {"Content-Type": "application/json"}, b'{"items":[],"next_cursor":null}'
        if req.full_url.endswith("/v1/invoices/inv_gis_001") and req.get_method() == "GET":
            return (
                200,
                {"Content-Type": "application/json"},
                b'{"invoice_id":"inv_gis_001","status":"paid"}',
            )
        if req.full_url.endswith("/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel"):
            return (
                200,
                {"Content-Type": "application/json"},
                b'{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"cancelled"}',
            )
        if req.full_url.endswith("/v1/balances"):
            return (
                200,
                {"Content-Type": "application/json"},
                b'[{"currency":"USDT","available":"125.50","on_hold":"0.00"}]',
            )
        return 404, {}, b'{"title":"Not Found","status":404}'

    handler = _FakeHTTPSHandler(responder)
    client = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=handler,
        clock=lambda: 1700000000.0,
    )

    # 1. GET /v1/time
    t = client.get_time()
    assert t["server_time"] == 1700000000
    assert captured[-1]["method"] == "GET"
    assert captured[-1]["url"] == "https://api.paymos.io/v1/time"
    assert captured[-1]["headers"]["accept-encoding"] == "identity"
    assert captured[-1]["headers"]["x-request-timestamp"] == "1700000000"
    assert captured[-1]["headers"]["authorization"].startswith("HMAC-SHA256 pk_test_key:")
    assert captured[-1]["headers"]["user-agent"] == "paymos-qgis/1.0.0"

    # 2. POST /v1/invoices
    inv = client.create_invoice(
        project_id="prj_1",
        amount="47.00",
        currency="USD",
        external_order_id="qgis-parcels-1",
        client_id="cust_42",
        products=[{"title": "Cadastral Layer", "quantity": 1, "unit_amount": "47.00"}],
    )
    assert inv["invoice_id"] == "inv_gis_001"
    assert captured[-1]["method"] == "POST"
    assert captured[-1]["url"] == "https://api.paymos.io/v1/invoices"
    sent_payload = json.loads(captured[-1]["body"].decode("utf-8"))
    assert sent_payload["client_id"] == "cust_42"
    assert sent_payload["products"][0]["title"] == "Cadastral Layer"

    # 3. GET /v1/invoices with canonical sorted query matching contract vector 03
    page = client.list_invoices(limit=50, project_id="prj/a", status=["paid_over", "paid"])
    assert page["items"] == []
    assert (
        captured[-1]["url"]
        == "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    )
    assert (
        captured[-1]["headers"]["authorization"]
        == "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    )

    # 4. GET /v1/invoices/{id}
    fetched = client.get_invoice("inv_gis_001")
    assert fetched["status"] == "paid"
    assert captured[-1]["url"] == "https://api.paymos.io/v1/invoices/inv_gis_001"

    # 5. POST /v1/invoices/{id}/cancel (empty body matches contract vector 02!)
    cancelled = client.cancel_invoice("inv_74BPZFhr9qy9Uz2fbRkdJX")
    assert cancelled["status"] == "cancelled"
    assert captured[-1]["body"] is None
    assert (
        captured[-1]["headers"]["authorization"]
        == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    )

    # 6. GET /v1/balances (with Payout key rk_test_*)
    payout_handler = _FakeHTTPSHandler(responder)
    payout_client = PaymosClient(
        "rk_test_payout",
        "sk_test_payout_secret",
        https_handler=payout_handler,
        clock=lambda: 1700000000.0,
    )
    balances = payout_client.get_balances()
    assert balances == [{"currency": "USDT", "available": "125.50", "on_hold": "0.00"}]
    assert captured[-1]["url"] == "https://api.paymos.io/v1/balances"
    assert captured[-1]["headers"]["authorization"].startswith("HMAC-SHA256 rk_test_payout:")


def test_api_errors_redact_secrets_and_parse_problem_details() -> None:
    secret = "sk_test_DoNotLeakMe123"
    key = "pk_test_MyKey123"
    problem_body = json.dumps(
        {
            "type": "https://paymos.io/docs/errors/codes#invalid_signature",
            "title": "Unauthorized",
            "status": 401,
            "detail": f"Invalid signature for {key} using {secret}",
            "code": "invalid_signature",
        }
    ).encode("utf-8")

    handler = _FakeHTTPSHandler(
        lambda req: (
            401,
            {
                "Content-Type": "application/problem+json",
                "X-Debug-Echo": secret,
                "Authorization": f"HMAC-SHA256 {key}:sig",
            },
            problem_body,
        )
    )
    client = PaymosClient(key, secret, https_handler=handler, clock=lambda: 1700000000.0)
    with pytest.raises(PaymosApiError) as exc_info:
        client.get_time()

    err = exc_info.value
    assert err.status == 401
    assert err.code == "invalid_signature"
    assert secret not in str(err)
    assert secret not in repr(err)
    assert secret not in err.raw_body
    assert secret not in json.dumps(err.headers)
    assert err.headers["authorization"] == "[REDACTED]"


def test_retry_policy_matches_contract() -> None:
    sleeps: list[float] = []
    attempts = {"count": 0}

    def flaky_get(req: urllib.request.Request) -> tuple[int, dict[str, str], bytes]:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return 503, {}, b'{"title":"Unavailable","status":503}'
        return 200, {}, b'{"server_time":1700000000}'

    client = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=_FakeHTTPSHandler(flaky_get),
        clock=lambda: 1700000000.0,
        sleep=sleeps.append,
    )
    assert client.get_time()["server_time"] == 1700000000
    assert attempts["count"] == 2
    assert len(sleeps) == 1

    # POST retries on 429 with Retry-After, but NEVER retries on 503
    post_attempts = {"count": 0}
    post_sleeps: list[float] = []

    def rate_limited_post(req: urllib.request.Request) -> tuple[int, dict[str, str], bytes]:
        post_attempts["count"] += 1
        if post_attempts["count"] == 1:
            return 429, {"Retry-After": "1"}, b'{"title":"Too Many Requests","status":429}'
        return 201, {}, b'{"invoice_id":"inv_ok","status":"awaiting_client"}'

    client2 = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=_FakeHTTPSHandler(rate_limited_post),
        clock=lambda: 1700000000.0,
        sleep=post_sleeps.append,
    )
    res = client2.create_invoice(
        project_id="prj_1", amount="10.00", currency="USD", external_order_id="ord-1"
    )
    assert res["invoice_id"] == "inv_ok"
    assert post_attempts["count"] == 2
    assert post_sleeps == [1.0]

    # POST on 503 must fail immediately without retry
    post503 = {"count": 0}

    def fail_503(req: urllib.request.Request) -> tuple[int, dict[str, str], bytes]:
        post503["count"] += 1
        return 503, {}, b'{"title":"Service Unavailable","status":503}'

    client3 = PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        https_handler=_FakeHTTPSHandler(fail_503),
        clock=lambda: 1700000000.0,
        sleep=lambda _: None,
    )
    with pytest.raises(PaymosApiError) as exc3:
        client3.create_invoice(
            project_id="prj_1", amount="10.00", currency="USD", external_order_id="ord-2"
        )
    assert exc3.value.status == 503
    assert post503["count"] == 1


def test_transport_error_redacts_secrets() -> None:
    secret = "sk_test_TransportLeakCheck"

    class _ErrorHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            raise urllib.error.URLError(f"boom {secret}")

    client = PaymosClient(
        "pk_test_key",
        secret,
        max_retries=0,
        https_handler=_ErrorHandler(),
        clock=lambda: 1700000000.0,
    )
    with pytest.raises(PaymosError) as exc_info:
        client.get_time()
    assert secret not in str(exc_info.value)
    assert secret not in (exc_info.value.cause_message or "")
