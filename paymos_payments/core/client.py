# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardened zero-dependency Python stdlib HTTPS client for Paymos Merchant API v1.

Security controls:
- Single canonical API origin: ``https://api.paymos.io`` (both Production and Sandbox).
- Strictly HTTPS-only (anti-SSRF validation blocks ``http://``, private/loopback/
  link-local/metadata IP ranges, internal hostnames, userinfo, and custom paths).
- TLS 1.2+ enforced via ``ssl.create_default_context()``.
- Custom ``NoRedirectHandler`` refuses all HTTP ``3xx`` responses fail-closed so
  signed ``Authorization`` headers are never forwarded to another origin.
- Sends ``Accept-Encoding: identity`` and enforces a strict 4 MiB streaming
  response cap + wall-clock deadline.
- Automatic linear-time secret redaction on all errors, headers, raw bodies, and repr.
- Exact canonical routes:
  - ``GET /v1/time``
  - ``POST /v1/invoices``
  - ``GET /v1/invoices``
  - ``GET /v1/invoices/{id}``
  - ``POST /v1/invoices/{id}/cancel``
  - ``GET /v1/balances``
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Optional, Union
from urllib.parse import urlsplit

from .checkout import validate_invoice_id
from .constants import (
    API_BASE_URL,
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_PAGE_LIMIT,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MIN_PAGE_LIMIT,
    MIN_TIMEOUT_SECONDS,
    REQUEST_TIMESTAMP_HEADER,
    USER_AGENT,
    is_deposit_network,
    is_invoice_status,
    is_supported_currency,
    validate_currency_amount,
)
from .errors import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    parse_retry_after_seconds,
    redact_secrets,
    reject_json_constant,
)
from .signer import (
    build_canonical_query,
    encode_path_segment,
    normalize_raw_query,
    sign_request_headers,
    validate_request_path,
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(test|live)_[\x21-\x39\x3b-\x7e]+$", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(test|live)_[\x21-\x7e]+$", re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:pk|rk|whsec|rs)_", re.IGNORECASE | re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_NON_PRINTABLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_RAW_HTTPS_URL_RE = re.compile(
    r"^https://(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?/?$",
    re.IGNORECASE | re.ASCII,
)
_CANONICAL_PORT_RE = re.compile(r"^[1-9]\d{0,4}$", re.ASCII)
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9]\d{0,2})$", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}$", re.ASCII)
_PUNYCODE_TLD_RE = re.compile(r"^xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?$", re.ASCII)
_HEX_IPV4_LABEL_RE = re.compile(r"^0x[0-9a-f]+$", re.ASCII)
_DECIMAL_OR_OCTAL_LABEL_RE = re.compile(r"^[0-9]+$", re.ASCII)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_BLOCKED_HOSTNAMES = frozenset(
    {"localhost", "ip6-localhost", "ip6-loopback", "metadata.google.internal"}
)
_BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".localdomain",
    ".lan",
    ".arpa",
)
_RESTRICTED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
_RESTRICTED_GLOBAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("2001::/23"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("3fff::/20"),
)
_RESPONSE_CHUNK_SIZE = 65_536


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib handler that refuses all HTTP 3xx redirects fail-closed.

    Overrides ``http_error_302`` (aliased to 301/303/307/308) directly so
    ``HTTPRedirectHandler`` never parses untrusted ``Location`` headers before
    handing the response to ``HTTPDefaultErrorHandler``.
    """

    def http_error_302(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        return None


def _is_restricted_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _RESTRICTED_IPV4_NETWORKS)


def _is_restricted_ipv6(addr: ipaddress.IPv6Address) -> bool:
    if addr not in _IPV6_GLOBAL_UNICAST:
        return True
    return any(addr in net for net in _RESTRICTED_GLOBAL_IPV6_NETWORKS)


def _is_valid_icann_tld(tld: str) -> bool:
    if _ALPHA_TLD_RE.fullmatch(tld):
        return True
    if _PUNYCODE_TLD_RE.fullmatch(tld):
        try:
            decoded = tld.encode("ascii").decode("idna")
            round_tripped = decoded.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
        if not decoded or decoded == tld or round_tripped != tld:
            return False
        return all(ch.isalpha() for ch in decoded)
    return False


def is_valid_base_url(raw_url: str) -> bool:
    """Strict HTTPS-only anti-SSRF validator for Paymos API ``base_url``.

    Accepts only public ``https://`` root origins (default ``https://api.paymos.io``).
    Rejects cleartext ``http://``, userinfo, queries, fragments, non-root paths,
    backslashes, non-ASCII, loopback/private/link-local/metadata IP ranges,
    non-global IPv6, and internal hostnames.
    """
    if not isinstance(raw_url, str) or not raw_url:
        return False
    if _NON_PRINTABLE_ASCII_RE.search(raw_url):
        return False

    raw_match = _RAW_HTTPS_URL_RE.fullmatch(raw_url)
    if raw_match is None:
        return False

    raw_host = raw_match.group(1).lower()
    raw_port = raw_match.group(2)

    if "%" in raw_host:
        return False
    if raw_port is not None:
        if not _CANONICAL_PORT_RE.fullmatch(raw_port):
            return False
        port_num = int(raw_port)
        if port_num < 1 or port_num > 65535:
            return False

    try:
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except ValueError:
        return False

    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.query != "" or parsed.fragment != "":
        return False
    if parsed.path not in ("", "/"):
        return False

    host = (parsed.hostname or "").lower()
    if not host or _NON_PRINTABLE_ASCII_RE.search(host) or "%" in host:
        return False
    if raw_port is not None and parsed_port != int(raw_port):
        return False

    if raw_host.startswith("["):
        if not raw_host.endswith("]"):
            return False
        inner = raw_host[1:-1]
        try:
            ipv6_addr = ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        if host != inner:
            return False
        return not _is_restricted_ipv6(ipv6_addr)

    parts = raw_host.split(".")
    if len(parts) == 4 and all(_CANONICAL_OCTET_RE.fullmatch(p) for p in parts):
        nums = [int(p) for p in parts]
        if all(0 <= n <= 255 for n in nums):
            try:
                ipv4_addr = ipaddress.IPv4Address(raw_host)
            except ValueError:
                return False
            if str(ipv4_addr) != raw_host or host != raw_host:
                return False
            return not _is_restricted_ipv4(ipv4_addr)
        return False

    if (
        raw_host != host
        or len(host) > 253
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
    ):
        return False

    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_HOSTNAME_SUFFIXES):
        return False

    labels = host.split(".")
    if len(labels) < 2:
        return False
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return False
    if (
        labels[-1].isdigit()
        or _HEX_IPV4_LABEL_RE.fullmatch(labels[-1]) is not None
        or all(
            _DECIMAL_OR_OCTAL_LABEL_RE.fullmatch(label) is not None
            or _HEX_IPV4_LABEL_RE.fullmatch(label) is not None
            for label in labels
        )
    ):
        return False
    return _is_valid_icann_tld(labels[-1])


def normalize_base_url(raw_url: str) -> str:
    """Validate and normalize an HTTPS-only Paymos API ``base_url`` without trailing slash."""
    if not is_valid_base_url(raw_url):
        raise PaymosConfigurationError(
            "base_url must be a valid public https:// root origin (default https://api.paymos.io); "
            "cleartext http:// and private/loopback/internal hosts are prohibited."
        )
    parsed = urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    host_repr = f"[{host}]" if ":" in host else host
    if parsed.port is not None and parsed.port != 443:
        return f"https://{host_repr}:{parsed.port}"
    return f"https://{host_repr}"


def validate_api_key(api_key: Any) -> tuple[str, str, str]:
    """Validate Paymos API key and return ``(key, key_type, environment)``.

    - ``pk_live_*`` / ``pk_test_*`` -> ``key_type='payment'``
    - ``rk_live_*`` / ``rk_test_*`` -> ``key_type='payout'``
    """
    if not isinstance(api_key, str) or not api_key:
        raise PaymosConfigurationError(
            "api_key must be a Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*)."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise PaymosConfigurationError(
            "api_key must start with pk_live_, pk_test_, rk_live_, or rk_test_ "
            "followed by printable ASCII characters without whitespace or ':'."
        )
    prefix, env = match.group(1), match.group(2)
    key_type = "payment" if prefix == "pk" else "payout"
    return api_key, key_type, env


def validate_api_secret(api_secret: Any, expected_env: str) -> str:
    """Validate Paymos API signing secret (``sk_test_*`` or ``sk_live_*``) matching environment."""
    if not isinstance(api_secret, str) or not api_secret or api_secret != api_secret.strip():
        raise PaymosConfigurationError(
            "api_secret must be a non-empty Paymos API secret (sk_test_* or sk_live_*) "
            "without leading or trailing whitespace."
        )
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise PaymosConfigurationError(
            "api_secret must be a Paymos API secret (sk_test_* or sk_live_*), "
            "never pk_*, rk_*, or whsec_*."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise PaymosConfigurationError(
            "api_secret must be a valid Paymos API secret starting with 'sk_test_' or 'sk_live_' "
            "followed by printable ASCII characters."
        )
    secret_env = match.group(1)
    if secret_env != expected_env:
        raise PaymosConfigurationError(
            f"api_secret environment ({secret_env}) does not match api_key environment ({expected_env})."
        )
    return api_secret


def _is_safe_method(method: str) -> bool:
    return method in ("GET", "HEAD", "OPTIONS")


def _should_retry_status(method: str, status: int) -> bool:
    if method == "POST":
        return status == 429
    if _is_safe_method(method):
        return status == 429 or (500 <= status <= 599)
    return False


def _backoff_seconds(base_delay: float, attempt: int, max_delay: float) -> float:
    computed = base_delay * (2 ** max(0, attempt - 1))
    if not math.isfinite(computed) or computed > max_delay:
        return max_delay
    return max(0.0, computed)


def build_ssl_context() -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ SSLContext using system trust roots."""
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _find_underlying_socket(fp: Any) -> Any:
    visited: set[int] = set()
    current = fp
    for _ in range(8):
        if current is None or id(current) in visited:
            return None
        visited.add(id(current))
        if callable(getattr(current, "settimeout", None)):
            return current
        next_obj = None
        for attr in ("_sock", "raw", "fp"):
            candidate = getattr(current, attr, None)
            if candidate is not None and id(candidate) not in visited:
                next_obj = candidate
                break
        current = next_obj
    return None


def _read_bounded_bytes(
    fp: Any,
    headers: Mapping[str, str],
    max_response_bytes: int,
    deadline: float,
    secrets: Sequence[str] = (),
) -> bytes:
    """Stream response body in bounded chunks, enforcing max_response_bytes (4 MiB) & deadline."""
    for key, val in headers.items():
        if key.lower() == "content-length":
            raw_len = str(val).strip()
            if raw_len.isascii() and raw_len.isdigit() and int(raw_len) > max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded max_response_bytes limit ({max_response_bytes} bytes).",
                    secrets=secrets,
                )
            break

    stream = (
        fp.fp
        if isinstance(fp, urllib.error.HTTPError) and getattr(fp, "fp", None) is not None
        else fp
    )
    sock = _find_underlying_socket(stream)
    read1_fn = getattr(stream, "read1", None)
    use_read1 = callable(read1_fn)
    chunks: list[bytes] = []
    total = 0

    while True:
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            raise TimeoutError("Paymos API response timed out while reading body.")
        if sock is not None:
            try:
                sock.settimeout(max(0.001, remaining_time))
            except OSError:
                pass
        remaining_bytes = max_response_bytes - total
        read_size = min(_RESPONSE_CHUNK_SIZE, remaining_bytes + 1)
        if use_read1:
            chunk = read1_fn(read_size)
        else:
            chunk = stream.read(min(read_size, 4096))
        if time.monotonic() > deadline:
            raise TimeoutError("Paymos API response timed out while reading body.")
        if not chunk:
            break
        total += len(chunk)
        if total > max_response_bytes:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded max_response_bytes limit ({max_response_bytes} bytes).",
                secrets=secrets,
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _normalize_invoice_product(product: Any) -> dict[str, Any]:
    if not isinstance(product, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    title = product.get("title")
    if not isinstance(title, str) or not title.strip() or _CONTROL_OR_C1_RE.search(title):
        raise PaymosConfigurationError(
            "Invoice product 'title' must be a non-empty string without control characters."
        )
    quantity = product.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1:
        raise PaymosConfigurationError("Invoice product 'quantity' must be a positive integer.")
    unit_amount = product.get("unit_amount")
    if (
        not isinstance(unit_amount, str)
        or not _NON_NEGATIVE_DECIMAL_RE.fullmatch(unit_amount.strip())
    ):
        raise PaymosConfigurationError(
            "Invoice product 'unit_amount' must be a non-negative decimal string."
        )
    normalized: dict[str, Any] = {
        "title": title.strip(),
        "quantity": quantity,
        "unit_amount": unit_amount.strip(),
    }
    description = product.get("description")
    if description is not None:
        if not isinstance(description, str) or _CONTROL_OR_C1_RE.search(description):
            raise PaymosConfigurationError(
                "Invoice product 'description' must be a string without control characters or None."
            )
        normalized["description"] = description
    return normalized


class PaymosClient:
    """Zero-dependency stdlib HTTPS-only client for Paymos Merchant API v1."""

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        base_url: str = API_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        max_retry_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
        clock: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        https_handler: Optional[urllib.request.HTTPSHandler] = None,
    ) -> None:
        clean_key, key_type, env = validate_api_key(api_key)
        clean_secret = validate_api_secret(api_secret, env)

        self._api_key = clean_key
        self._api_secret = clean_secret
        self._key_type = key_type
        self._environment = env

        self.base_url = normalize_base_url(base_url)
        self._base_origin = urlsplit(self.base_url)

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < MIN_TIMEOUT_SECONDS
            or timeout_seconds > MAX_TIMEOUT_SECONDS
        ):
            raise PaymosConfigurationError(
                f"timeout_seconds must be a finite number between "
                f"{MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
            )
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
            or max_response_bytes > MAX_RESPONSE_BYTES
        ):
            raise PaymosConfigurationError(
                f"max_response_bytes must be an integer between 1 and {MAX_RESPONSE_BYTES} (4 MiB)."
            )
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError(
                "base_delay_seconds must be a non-negative finite number."
            )
        if (
            isinstance(max_retry_delay_seconds, bool)
            or not isinstance(max_retry_delay_seconds, (int, float))
            or not math.isfinite(max_retry_delay_seconds)
            or max_retry_delay_seconds < 0
        ):
            raise PaymosConfigurationError(
                "max_retry_delay_seconds must be a non-negative finite number."
            )

        self._timeout_seconds = float(timeout_seconds)
        self._max_response_bytes = max_response_bytes
        self._max_retries = max_retries
        self._base_delay_seconds = float(base_delay_seconds)
        self._max_retry_delay_seconds = float(max_retry_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._ssl_context = ssl_context if ssl_context is not None else build_ssl_context()
        transport_handler = (
            https_handler
            if https_handler is not None
            else urllib.request.HTTPSHandler(context=self._ssl_context)
        )
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            NoRedirectHandler(),
            transport_handler,
        )

    @property
    def api_key(self) -> str:
        """Configured API key identifier (never returns the signing secret)."""
        return self._api_key

    @property
    def key_type(self) -> str:
        """Key role: ``'payment'`` (``pk_*``) or ``'payout'`` (``rk_*``)."""
        return self._key_type

    @property
    def environment(self) -> str:
        """Key environment: ``'test'`` (Sandbox) or ``'live'`` (Production)."""
        return self._environment

    @property
    def is_sandbox(self) -> bool:
        return self._environment == "test"

    def _secrets(self) -> tuple[str, str]:
        return (self._api_secret, self._api_key)

    def __repr__(self) -> str:
        prefix = self._api_key[:10] + "***" if len(self._api_key) > 10 else "***"
        return (
            f"PaymosClient(api_key={prefix!r}, api_secret='[REDACTED]', "
            f"key_type={self._key_type!r}, environment={self._environment!r}, "
            f"base_url={self.base_url!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Union[Mapping[str, Any], str]] = None,
        payload: Optional[Mapping[str, Any]] = None,
        authenticated: bool = True,
    ) -> Any:
        """Execute a signed (or unauthenticated) HTTPS request to the Paymos Merchant API v1."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError(
                "HTTP method must be a non-empty ASCII alphabetic token."
            )
        upper_method = method.upper()
        secrets = self._secrets()

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        try:
            query_str = normalize_raw_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        body_bytes: Optional[bytes] = None
        if payload is not None:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError(
                    "Request payload must be a JSON object mapping or None."
                )
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(
                    f"Request payload could not be serialized to strict JSON: {exc}",
                    secrets=secrets,
                ) from None

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_url = urlsplit(url)
        if (
            parsed_url.scheme != "https"
            or parsed_url.scheme != self._base_origin.scheme
            or parsed_url.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError(
                "Constructed request URL diverged from HTTPS base_url origin."
            )

        can_retry_transport = _is_safe_method(upper_method)

        for attempt in range(self._max_retries + 1):
            headers: dict[str, str] = {
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": USER_AGENT,
            }
            if authenticated:
                timestamp = int(self._clock())
                signed = sign_request_headers(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
                headers["Authorization"] = signed.authorization
                headers[REQUEST_TIMESTAMP_HEADER] = signed.timestamp

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            req = urllib.request.Request(
                url=url,
                data=body_bytes,
                headers=headers,
                method=upper_method,
            )

            deadline = time.monotonic() + self._timeout_seconds
            status_code = 0
            resp_headers: dict[str, str] = {}
            raw_bytes = b""

            try:
                try:
                    with self._opener.open(req, timeout=self._timeout_seconds) as resp:
                        status_code = int(getattr(resp, "status", resp.getcode()))
                        resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
                        if 300 <= status_code < 400:
                            raise PaymosRedirectError(status_code, secrets=secrets) from None
                        raw_bytes = _read_bounded_bytes(
                            resp,
                            resp_headers,
                            self._max_response_bytes,
                            deadline,
                            secrets=secrets,
                        )
                except urllib.error.HTTPError as http_err:
                    status_code = int(http_err.code)
                    resp_headers = (
                        {str(k): str(v) for k, v in http_err.headers.items()}
                        if http_err.headers is not None
                        else {}
                    )
                    try:
                        if 300 <= status_code < 400:
                            raise PaymosRedirectError(status_code, secrets=secrets) from None
                        if (
                            _should_retry_status(upper_method, status_code)
                            and attempt < self._max_retries
                        ):
                            raw_bytes = b""
                        else:
                            raw_bytes = _read_bounded_bytes(
                                http_err,
                                resp_headers,
                                self._max_response_bytes,
                                deadline,
                                secrets=secrets,
                            )
                    finally:
                        http_err.close()
            except (PaymosResponseTooLargeError, PaymosRedirectError):
                raise
            except (
                urllib.error.URLError,
                OSError,
                TimeoutError,
                http.client.HTTPException,
            ) as exc:
                if can_retry_transport and attempt < self._max_retries:
                    delay = _backoff_seconds(
                        self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                    )
                    if delay > 0:
                        self._sleep(delay)
                    continue
                raise PaymosError(
                    f"Paymos request failed: {redact_secrets(str(exc), secrets)}",
                    secrets=secrets,
                    cause=exc,
                ) from None

            if _should_retry_status(upper_method, status_code) and attempt < self._max_retries:
                retry_after = parse_retry_after_seconds(
                    resp_headers,
                    now=self._clock(),
                    max_delay_seconds=self._max_retry_delay_seconds,
                )
                backoff = _backoff_seconds(
                    self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                )
                delay = min(max(backoff, retry_after or 0.0), self._max_retry_delay_seconds)
                if delay > 0:
                    self._sleep(delay)
                continue

            body_text_resp = raw_bytes.decode("utf-8", errors="replace")
            if not (200 <= status_code < 300):
                raise PaymosApiError(
                    status_code,
                    body_text_resp,
                    resp_headers,
                    secrets=secrets,
                )

            if not raw_bytes:
                return {}

            try:
                return json.loads(body_text_resp, parse_constant=reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                raise PaymosError(
                    "Paymos API returned invalid JSON.",
                    secrets=secrets,
                ) from None

        raise PaymosError("Paymos request exhausted retries.", secrets=secrets)

    # ------------------------------------------------------------------
    # Canonical Paymos Merchant API v1 routes
    # ------------------------------------------------------------------

    def get_time(self) -> dict[str, Any]:
        """``GET /v1/time`` — fetch canonical Paymos server Unix timestamp."""
        result = self.request("GET", "/v1/time")
        if not isinstance(result, dict):
            raise PaymosError("Unexpected response format from GET /v1/time.")
        return result

    def create_invoice(
        self,
        *,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: Optional[str] = None,
        customer_fee_percent: Optional[int] = None,
        client_id: Optional[str] = None,
        products: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> dict[str, Any]:
        """``POST /v1/invoices`` — create a Paymos invoice."""
        if (
            not isinstance(project_id, str)
            or not project_id.strip()
            or _CONTROL_OR_C1_RE.search(project_id)
        ):
            raise PaymosConfigurationError(
                "project_id must be a non-empty string without control characters."
            )
        if not isinstance(currency, str) or not is_supported_currency(currency):
            raise PaymosConfigurationError(
                f"Unsupported currency {currency!r}; expected one of Paymos's 45 ISO 4217 "
                "fiat currencies or 5 supported crypto assets."
            )
        clean_currency = currency.strip().upper()
        try:
            clean_amount = validate_currency_amount(amount, clean_currency)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None

        if (
            not isinstance(external_order_id, str)
            or not external_order_id.strip()
            or _CONTROL_OR_C1_RE.search(external_order_id)
        ):
            raise PaymosConfigurationError(
                "external_order_id must be a non-empty string without control characters."
            )

        payload: dict[str, Any] = {
            "project_id": project_id.strip(),
            "amount": clean_amount,
            "currency": clean_currency,
            "external_order_id": external_order_id.strip(),
        }

        if network is not None:
            if not isinstance(network, str) or not is_deposit_network(network):
                raise PaymosConfigurationError(
                    f"Unsupported deposit network {network!r}; expected one of the 13 Paymos deposit networks."
                )
            payload["network"] = network.strip().upper()

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or customer_fee_percent < 0
                or customer_fee_percent > 100
            ):
                raise PaymosConfigurationError(
                    "customer_fee_percent must be an integer between 0 and 100."
                )
            payload["customer_fee_percent"] = customer_fee_percent

        if client_id is not None:
            if (
                not isinstance(client_id, str)
                or not client_id.strip()
                or _CONTROL_OR_C1_RE.search(client_id)
            ):
                raise PaymosConfigurationError(
                    "client_id must be a non-empty string without control characters."
                )
            payload["client_id"] = client_id.strip()

        if products is not None:
            if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
                raise PaymosConfigurationError("products must be a sequence of product mappings.")
            if len(products) < 1 or len(products) > 50:
                raise PaymosConfigurationError("products must contain between 1 and 50 items.")
            payload["products"] = [_normalize_invoice_product(item) for item in products]

        result = self.request("POST", "/v1/invoices", payload=payload)
        if not isinstance(result, dict):
            raise PaymosError("Unexpected response format from POST /v1/invoices.")
        return result

    def list_invoices(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        status: Optional[Union[str, Sequence[str]]] = None,
        external_order_id: Optional[str] = None,
        project_id: Optional[str] = None,
        created_from: Optional[int] = None,
        created_to: Optional[int] = None,
    ) -> dict[str, Any]:
        """``GET /v1/invoices`` — list invoices with canonical RFC 3986 query parameters."""
        params: dict[str, Any] = {}
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or limit < MIN_PAGE_LIMIT
                or limit > MAX_PAGE_LIMIT
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit

        if cursor is not None:
            if not isinstance(cursor, str) or not cursor or _CONTROL_OR_C1_RE.search(cursor):
                raise PaymosConfigurationError(
                    "cursor must be a non-empty string without control characters."
                )
            params["cursor"] = cursor

        if status is not None:
            if isinstance(status, str):
                statuses = [status]
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                statuses = list(status)
            else:
                raise PaymosConfigurationError("status must be a status string or sequence of strings.")
            if not statuses:
                raise PaymosConfigurationError("status filter cannot be empty.")
            for st in statuses:
                if not isinstance(st, str) or not is_invoice_status(st):
                    raise PaymosConfigurationError(f"Unsupported invoice status filter: {st!r}.")
            params["status"] = statuses

        if external_order_id is not None:
            if (
                not isinstance(external_order_id, str)
                or not external_order_id
                or _CONTROL_OR_C1_RE.search(external_order_id)
            ):
                raise PaymosConfigurationError(
                    "external_order_id filter must be a non-empty string without control characters."
                )
            params["external_order_id"] = external_order_id

        if project_id is not None:
            if (
                not isinstance(project_id, str)
                or not project_id
                or _CONTROL_OR_C1_RE.search(project_id)
            ):
                raise PaymosConfigurationError(
                    "project_id filter must be a non-empty string without control characters."
                )
            params["project_id"] = project_id

        for bound_name, bound_val in (("created_from", created_from), ("created_to", created_to)):
            if bound_val is not None:
                if (
                    isinstance(bound_val, bool)
                    or not isinstance(bound_val, int)
                    or bound_val < 0
                    or bound_val > MAX_PAYMOS_UNIX_TIMESTAMP
                ):
                    raise PaymosConfigurationError(
                        f"{bound_name} must be an integer Unix timestamp between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
                    )
                params[bound_name] = bound_val

        query_str = build_canonical_query(params)
        result = self.request("GET", "/v1/invoices", query=query_str)
        if not isinstance(result, dict):
            raise PaymosError("Unexpected response format from GET /v1/invoices.")
        return result

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """``GET /v1/invoices/{id}`` — retrieve a single invoice by ID."""
        clean_id = validate_invoice_id(invoice_id)
        seg = encode_path_segment(clean_id, field_name="invoice_id")
        result = self.request("GET", f"/v1/invoices/{seg}")
        if not isinstance(result, dict):
            raise PaymosError("Unexpected response format from GET /v1/invoices/{id}.")
        return result

    def cancel_invoice(self, invoice_id: str, *, reason: Optional[str] = None) -> dict[str, Any]:
        """``POST /v1/invoices/{id}/cancel`` — cancel an open invoice."""
        clean_id = validate_invoice_id(invoice_id)
        seg = encode_path_segment(clean_id, field_name="invoice_id")
        payload: Optional[dict[str, Any]] = None
        if reason is not None:
            if (
                not isinstance(reason, str)
                or not reason.strip()
                or len(reason) > 500
                or _CONTROL_OR_C1_RE.search(reason)
            ):
                raise PaymosConfigurationError(
                    "Cancellation reason must be 1-500 characters without control characters."
                )
            payload = {"reason": reason}
        result = self.request("POST", f"/v1/invoices/{seg}/cancel", payload=payload)
        if not isinstance(result, dict):
            raise PaymosError("Unexpected response format from POST /v1/invoices/{id}/cancel.")
        return result

    def get_balances(self) -> Any:
        """``GET /v1/balances`` — retrieve merchant balances per asset (requires Payout key ``rk_*``)."""
        return self.request("GET", "/v1/balances")
