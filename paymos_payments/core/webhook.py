# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline Paymos ``X-Webhook-Signature`` verifier with rotation & constant-time checks.

Wire specification (plugins/sdk-conformance/contract.json):
- Header: ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]``
- Signed payload: ``{t}.{raw_utf8_body_bytes}``
- Fail-closed parsing:
  - Rejects any whitespace (leading, trailing, or embedded) and non-printable ASCII
  - Rejects unknown keys (only ``t`` and ``v1`` are permitted)
  - Rejects missing or duplicate ``t=`` entries and leading-zero timestamps
  - Rejects uppercase hex characters in ``v1=`` (strictly 64 lowercase hex digits)
  - Rejects timestamps outside the replay tolerance window (default 300s, max 86400s)
- Multi-``v1=`` header values and multi-secret rotation evaluated without early-exit
  timing leaks using ``hmac.compare_digest``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional, Union

from .constants import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    MAX_WEBHOOK_HEADER_LENGTH,
    MAX_WEBHOOK_SECRETS,
    MAX_WEBHOOK_SIGNATURES,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event_type,
)
from .errors import (
    PaymosWebhookPayloadError,
    PaymosWebhookSignatureError,
    reject_json_constant,
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]

_CANONICAL_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: Optional[str] = None
    message: str = ""
    timestamp: Optional[int] = None
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    matched_signature: Optional[str] = None
    signature_count: int = 0
    skew_seconds: Optional[int] = None


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _to_required_bytes(body: Any) -> Optional[bytes]:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return _encode_utf8_or_none(body)
    return None


def _normalize_secrets(secret: Optional[SecretInput]) -> Optional[list[bytes]]:
    """Normalize a single secret or sequence of rotated secrets into UTF-8 byte keys."""
    if secret is None:
        return None
    if isinstance(secret, str):
        candidates: list[Any] = [secret]
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        candidates = list(secret)
    else:
        return None

    if not candidates or len(candidates) > MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[bytes] = []
    for item in candidates:
        if not isinstance(item, str) or not item or not item.strip():
            return None
        key_bytes = _encode_utf8_or_none(item)
        if key_bytes is None:
            return None
        encoded.append(key_bytes)
    return encoded


def parse_webhook_signature_header(header: Optional[str]) -> Optional[ParsedWebhookHeader]:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={lower_hex64}[,v1=...]``.

    Fails closed (returns ``None``) on:
    - Non-string, empty, or oversized (> 8192 bytes) headers
    - Any whitespace (spaces, tabs, CR, LF) or non-ASCII/control characters
    - Empty comma-separated tokens (leading, trailing, or double commas)
    - Unknown keys (only ``t`` and ``v1`` are allowed)
    - Missing or duplicate ``t=`` entries, or non-canonical/leading-zero timestamps
    - Missing, uppercase, malformed, or >16 ``v1=`` signatures
    """
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: Optional[int] = None
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        sep_idx = part.find("=")
        if sep_idx < 1:
            return None
        key = part[:sep_idx]
        value = part[sep_idx + 1 :]
        if not value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_NONNEG_INT_RE.fullmatch(value):
                return None
            parsed_ts = int(value)
            if parsed_ts < 0 or parsed_ts > MAX_PAYMOS_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            # Fail closed on any unknown header key.
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(timestamp=timestamp, signatures=tuple(signatures))


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over ``{timestamp}.{raw_body}``."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("Webhook secret must be a non-empty string.")
    secret_bytes = _encode_utf8_or_none(secret)
    if secret_bytes is None:
        raise ValueError("Webhook secret must be valid UTF-8.")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp < 0
        or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be an integer between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
        )
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: Optional[str] = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret.strip():
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> WebhookVerificationResult:
    """Offline fail-closed Paymos ``X-Webhook-Signature`` verification.

    Supports both multi-``v1=`` header values and multi-secret rotation
    (passing a sequence of secrets) without early-exit timing leaks.
    """
    secret_bytes_list = _normalize_secrets(secret)
    if secret_bytes_list is None:
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="At least one valid non-empty UTF-8 webhook signing secret is required.",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook raw_body must be bytes or valid UTF-8 string.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook replay tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds < 0
            or now_seconds > MAX_PAYMOS_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a non-negative integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message=(
                f"Webhook timestamp skew ({skew}s) exceeds the "
                f"{tolerance_seconds}s replay window."
            ),
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_payload = f"{parsed.timestamp}.".encode("ascii") + raw_bytes
    expected_digests = [
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
        for key_bytes in secret_bytes_list
    ]
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    # Compare EVERY (secret, candidate) pair in constant time with zero early exits.
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    matched_sig: Optional[str] = None
    for secret_idx, expected_digest in enumerate(expected_digests):
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            is_match = hmac.compare_digest(candidate_digest, expected_digest)
            if is_match and matched_index is None:
                matched_index = sig_idx
                matched_secret_index = secret_idx
                matched_sig = parsed.signatures[sig_idx]

    if matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_secret_index=matched_secret_index,
            matched_signature=matched_sig,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature did not match payload bytes.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> bool:
    """Return True iff the Paymos ``X-Webhook-Signature`` header is valid for ``raw_body``."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    ).valid


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
    require_known_event_type: bool = False,
) -> dict[str, Any]:
    """Verify ``X-Webhook-Signature`` over raw UTF-8 bytes, then decode and validate envelope JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    )
    if not result.valid:
        raise PaymosWebhookSignatureError(
            result.reason or "signature_mismatch",
            result.message or "Webhook signature verification failed.",
            timestamp=result.timestamp,
            skew_seconds=result.skew_seconds,
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise PaymosWebhookPayloadError("invalid_utf8", "Webhook body must be valid UTF-8.")

    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PaymosWebhookPayloadError(
            "invalid_utf8", "Webhook body is not valid UTF-8."
        ) from exc

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = json.loads(json_text, parse_constant=reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PaymosWebhookPayloadError(
            "invalid_json", "Webhook body is not valid JSON."
        ) from exc

    if not isinstance(parsed, dict):
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook payload must be a JSON object."
        )

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if not isinstance(event_id, str) or not event_id.strip():
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook event_id must be a non-empty string."
        )
    if not isinstance(event_type, str) or not event_type.strip():
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook event_type must be a non-empty string."
        )
    if require_known_event_type and not is_webhook_event_type(event_type):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            f"Unsupported Paymos webhook event_type: {event_type!r}.",
        )
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook version must be a positive integer."
        )
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at < 0
        or occurred_at > MAX_PAYMOS_UNIX_TIMESTAMP
    ):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            f"Webhook occurred_at must be an integer between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}.",
        )
    if not isinstance(data, dict):
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook data must be a JSON object."
        )

    return parsed
