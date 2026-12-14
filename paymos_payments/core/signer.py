# SPDX-License-Identifier: GPL-2.0-or-later
"""Canonical Paymos Merchant API v1 HMAC-SHA256 request signer.

Wire specification (plugins/sdk-conformance/contract.json):
- ``Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}``
- ``X-Request-Timestamp: {unix_seconds}``
- Canonical string-to-sign:
  ``"{timestamp}\\n{UPPERCASE_METHOD}\\n{path}\\n{query_with_optional_leading_question_mark}\\n{body_hash}"``
- ``body_hash``: lowercase hex SHA-256 of exact UTF-8 body bytes, or ``""`` when
  the request has no body (NEVER ``sha256("") = e3b0c442...``).
- Query encoding: RFC 3986 percent-encoding (``-._~`` unreserved), sorted keys,
  sorted repeated values, leading ``?`` included when non-empty.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Optional, Union
from urllib.parse import quote, unquote

from .constants import (
    AUTHORIZATION_SCHEME,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    REQUEST_TIMESTAMP_HEADER,
)
from .errors import redact_secrets

RawBodyInput = Union[bytes, bytearray, memoryview, str]

_VALID_API_KEY_RE = re.compile(r"^[!-9;-~]+$", re.ASCII)
_PRINTABLE_ASCII_SECRET_RE = re.compile(r"^[\x21-\x7e]+$", re.ASCII)
_FORBIDDEN_API_KEY_PREFIX_RE = re.compile(r"^(?:sk|whsec|rs)_", re.IGNORECASE | re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:pk|rk|whsec|rs)_", re.IGNORECASE | re.ASCII)
_SK_PREFIX_RE = re.compile(r"^sk_", re.IGNORECASE | re.ASCII)
_VALID_SK_SECRET_RE = re.compile(r"^sk_(?:test|live)_[\x21-\x7e]+$", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_CANONICAL_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*$", re.ASCII)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00|0a|0d|3f|23)", re.IGNORECASE | re.ASCII)
_ENCODED_CONTROL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE | re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_FORBIDDEN_PATH_SEGMENT_CHARS = frozenset("%/\\?#;")


@dataclass(frozen=True)
class SignedRequest:
    """Canonical HMAC-SHA256 signed Paymos request artifacts with redacted repr/str."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        safe_headers = {
            k: ("HMAC-SHA256 [REDACTED]" if k.lower() == "authorization" else redact_secrets(v))
            for k, v in self.headers.items()
        }
        return (
            f"SignedRequest(timestamp={self.timestamp!r}, body_hash={self.body_hash!r}, "
            f"signature='[REDACTED]', authorization='HMAC-SHA256 [REDACTED]', "
            f"headers={safe_headers!r})"
        )

    def __str__(self) -> str:
        return repr(self)


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _unquote_strict_or_none(value: str) -> Optional[str]:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def _to_optional_bytes(body: Optional[RawBodyInput]) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        raw = _encode_utf8_or_none(body)
        if raw is None:
            raise ValueError("Request body string must be valid UTF-8.")
        return raw
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encoding (unreserved characters ``-._~`` only)."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if _encode_utf8_or_none(value) is None:
        raise ValueError("URI component must be valid UTF-8.")
    return quote(value, safe="-._~")


def encode_path_segment(value: str, field_name: str = "id") -> str:
    """Validate and RFC 3986 encode a single Paymos resource ID path segment."""
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or _CONTROL_OR_C1_RE.search(value)
        or value in (".", "..")
        or ".." in value
        or any(ch.isspace() or ch in _FORBIDDEN_PATH_SEGMENT_CHARS for ch in value)
    ):
        raise ValueError(
            f"Parameter '{field_name}' must be a non-empty ASCII path segment without "
            "whitespace, dot traversal, '/', '\\\\', '?', '#', '%', ';', or control characters."
        )
    return rfc3986_encode(value)


def validate_request_path(path: str) -> str:
    """Validate a Paymos API path against CRLF, NUL, non-ASCII, traversal, and delimiter tricks."""
    if (
        not isinstance(path, str)
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or path.startswith("//")
        or any(ch in path for ch in ("?", "#", "\\"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_TRAVERSAL_RE.search(path)
    ):
        raise ValueError(
            "Request path must start with '/' and contain only printable ASCII characters "
            "without traversal segments, backslashes, '?', '#', or whitespace."
        )
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments ('.' or '..').")
        decoded = _unquote_strict_or_none(segment)
        if decoded is None:
            raise ValueError("Request path contains invalid UTF-8 percent-encoding.")
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or "\x00" in decoded
            or _CONTROL_OR_C1_RE.search(decoded)
        ):
            raise ValueError(
                "Request path contains disallowed percent-encoded traversal or control characters."
            )
    return path


def build_canonical_query(params: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Build a canonical Paymos query string (RFC 3986 encoded, sorted keys & repeated values).

    Returns ``""`` when empty, or ``"?..."`` when at least one query parameter is present.
    """
    if params is None or params == "" or params == "?":
        return ""

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError(
                "Query string must be ASCII without '#', whitespace, or control characters."
            )
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        encoded_pairs: list[tuple[str, str]] = []
        for pair in raw_query.split("&"):
            if not pair or "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_val = pair.split("=", 1)
            if not raw_key or not raw_val:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if _BAD_PERCENT_ESCAPE_RE.search(raw_key) or _BAD_PERCENT_ESCAPE_RE.search(raw_val):
                raise ValueError("Query string contains malformed percent-encoding.")
            dec_key = _unquote_strict_or_none(raw_key)
            dec_val = _unquote_strict_or_none(raw_val)
            if (
                dec_key is None
                or dec_val is None
                or not dec_key
                or not dec_val
                or _CONTROL_OR_C1_RE.search(dec_key)
                or _CONTROL_OR_C1_RE.search(dec_val)
            ):
                raise ValueError("Query parameters contain invalid UTF-8 or control characters.")
            encoded_pairs.append((rfc3986_encode(dec_key), rfc3986_encode(dec_val)))
        encoded_pairs.sort()
        return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    encoded_pairs = []
    for key, raw_value in params.items():
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without controls.")
        if raw_value is None:
            continue
        enc_key = rfc3986_encode(key)
        if isinstance(raw_value, Sequence) and not isinstance(raw_value, (str, bytes, bytearray)):
            if len(raw_value) == 0:
                raise ValueError(f"Query filter '{key}' cannot be empty.")
            for item in raw_value:
                if isinstance(item, bool) or not isinstance(item, (str, int)):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                item_str = str(item)
                if not item_str or _CONTROL_OR_C1_RE.search(item_str):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                encoded_pairs.append((enc_key, rfc3986_encode(item_str)))
        else:
            if isinstance(raw_value, bool) or not isinstance(raw_value, (str, int)):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            val_str = str(raw_value)
            if not val_str or _CONTROL_OR_C1_RE.search(val_str):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            encoded_pairs.append((enc_key, rfc3986_encode(val_str)))

    if not encoded_pairs:
        return ""
    encoded_pairs.sort()
    return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)


def normalize_raw_query(query: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Normalize a query string or mapping for request signing and transport."""
    if query is None or query == "" or query == "?":
        return ""
    if isinstance(query, Mapping):
        return build_canonical_query(query)
    if isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError(
                "Request query must be ASCII without '#', whitespace, or control characters."
            )
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q:
            raise ValueError("Request query must not contain multiple '?' characters.")
        if _BAD_PERCENT_ESCAPE_RE.search(raw_q):
            raise ValueError("Request query contains malformed percent-encoding.")
        if _ENCODED_CONTROL_RE.search(raw_q):
            raise ValueError("Request query must not contain percent-encoded control characters.")
        decoded_q = _unquote_strict_or_none(raw_q)
        if decoded_q is None or _CONTROL_OR_C1_RE.search(decoded_q):
            raise ValueError("Request query contains invalid UTF-8 or control characters.")
        return f"?{raw_q}" if raw_q else ""
    raise TypeError("Request query must be a string, mapping, or None.")


def sha256_body_hash(body: Optional[RawBodyInput] = None) -> str:
    """Return lowercase hex SHA-256 of exact body bytes, or '' when empty (never sha256(''))."""
    raw = _to_optional_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def normalize_signing_timestamp(timestamp: Union[int, str]) -> str:
    """Validate and normalize a non-negative Unix timestamp string for signing."""
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a non-negative integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp < 0 or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
            )
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _CANONICAL_NONNEG_INT_RE.fullmatch(timestamp):
            raise ValueError("Request timestamp must be a canonical non-negative integer string.")
        parsed = int(timestamp)
        if parsed < 0 or parsed > MAX_PAYMOS_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
            )
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def build_string_to_sign(
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> str:
    """Build canonical string-to-sign: ``'{ts}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}'``."""
    ts_str = normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = normalize_raw_query(query)
    body_hash = sha256_body_hash(body)
    return f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"


def sign_request_headers(
    api_key: str,
    api_secret: str,
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> SignedRequest:
    """Sign a Paymos Merchant API v1 request using canonical HMAC-SHA256."""
    if not isinstance(api_key, str) or not _VALID_API_KEY_RE.fullmatch(api_key):
        raise ValueError(
            "api_key must be a non-empty printable ASCII string without whitespace, ':', or controls."
        )
    if _FORBIDDEN_API_KEY_PREFIX_RE.match(api_key):
        raise ValueError(
            "api_key must be a Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*); "
            "secret prefixes ('sk_*', 'whsec_*') are rejected."
        )

    if (
        not isinstance(api_secret, str)
        or not api_secret
        or not _PRINTABLE_ASCII_SECRET_RE.fullmatch(api_secret)
    ):
        raise ValueError(
            "api_secret must be a non-empty printable ASCII string without whitespace or controls."
        )
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise ValueError(
            "api_secret must be a Paymos API secret (sk_live_* or sk_test_*), "
            "never pk_*, rk_*, or whsec_*."
        )
    if _SK_PREFIX_RE.match(api_secret) and not _VALID_SK_SECRET_RE.fullmatch(api_secret):
        raise ValueError(
            "api_secret starting with 'sk_' must use 'sk_test_*' or 'sk_live_*' with non-empty suffix."
        )

    ts_str = normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = normalize_raw_query(query)
    body_hash = sha256_body_hash(body)

    canonical = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(
        api_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"{AUTHORIZATION_SCHEME} {api_key}:{signature}"
    headers = MappingProxyType(
        {
            "Authorization": authorization,
            REQUEST_TIMESTAMP_HEADER: ts_str,
        }
    )
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=canonical,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )
