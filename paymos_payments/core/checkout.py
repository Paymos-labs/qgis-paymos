# SPDX-License-Identifier: GPL-2.0-or-later
"""Hosted checkout URL builder and strict allowlist validator for Paymos invoices.

Canonical hosted checkout link format:
  ``https://checkout.paymos.io/invoice/{invoice_id}``

Also validates API-returned ``payment_url`` values on ``paymos.io`` or
``*.paymos.io`` (such as ``https://pay.paymos.io/i/{invoice_id}``) before
opening in the user's desktop browser.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from .constants import CHECKOUT_BASE_URL
from .errors import PaymosConfigurationError

INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$", re.ASCII)
_DISALLOWED_URL_CHARS_RE = re.compile(r'[\x00-\x20\x7f-\x9f\\<>"\'`]')
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_ENCODED_CONTROL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE | re.ASCII)
_SECRET_SNIPPETS = ("sk_live_", "sk_test_", "whsec_", "rk_live_", "rk_test_")
_MAX_URL_LENGTH = 2048
_MAX_DECODE_PASSES = 5


def validate_invoice_id(invoice_id: str) -> str:
    """Validate an invoice identifier against ``^[A-Za-z0-9_-]{1,128}$``."""
    if not isinstance(invoice_id, str) or not INVOICE_ID_RE.fullmatch(invoice_id):
        raise PaymosConfigurationError(
            "invoice_id must match ^[A-Za-z0-9_-]{1,128}$ (1-128 ASCII letters, digits, '_' or '-')."
        )
    return invoice_id


def build_checkout_url(invoice_id: str) -> str:
    """Build canonical hosted checkout URL ``https://checkout.paymos.io/invoice/{id}``."""
    clean_id = validate_invoice_id(invoice_id)
    return f"{CHECKOUT_BASE_URL}{clean_id}"


def validate_checkout_url(url: str) -> str:
    """Strictly validate a Paymos HTTPS checkout URL on ``paymos.io`` or ``*.paymos.io``.

    Rejects non-HTTPS schemes, userinfo (``@``), custom ports, IP literals,
    backslashes, whitespace/control characters, percent-encoded controls,
    arbitrary third-party hosts, and accidental secret key smuggling.
    """
    if not isinstance(url, str) or not url or len(url) > _MAX_URL_LENGTH:
        raise PaymosConfigurationError("Checkout URL must be a non-empty HTTPS URL up to 2048 chars.")
    if not url.isascii() or _DISALLOWED_URL_CHARS_RE.search(url):
        raise PaymosConfigurationError("Checkout URL contains disallowed characters or whitespace.")
    if not url.startswith("https://"):
        raise PaymosConfigurationError(
            "Checkout URL must use https:// on paymos.io or a *.paymos.io subdomain."
        )

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise PaymosConfigurationError("Checkout URL could not be parsed.") from exc

    if parsed.scheme != "https":
        raise PaymosConfigurationError("Checkout URL must use https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PaymosConfigurationError("Checkout URL must not contain embedded credentials.")
    if ":" in parsed.netloc or "[" in parsed.netloc or "]" in parsed.netloc:
        raise PaymosConfigurationError("Checkout URL must not specify custom ports or IP literals.")

    host = (parsed.hostname or "").lower()
    if (
        not host
        or host != parsed.netloc.lower()
        or len(host) > 253
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
    ):
        raise PaymosConfigurationError("Checkout URL contains a malformed hostname.")

    labels = host.split(".")
    if len(labels) < 2 or any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise PaymosConfigurationError("Checkout URL hostname failed RFC 1123 validation.")
    if all(label.isdigit() for label in labels):
        raise PaymosConfigurationError("Checkout URL must not use an IP literal host.")

    if host != "paymos.io" and not host.endswith(".paymos.io"):
        raise PaymosConfigurationError(
            "Checkout URL host must be paymos.io or a *.paymos.io subdomain."
        )

    cur = url
    for _ in range(_MAX_DECODE_PASSES):
        lower_cur = cur.lower()
        if _ENCODED_CONTROL_RE.search(cur) or _DISALLOWED_URL_CHARS_RE.search(cur):
            raise PaymosConfigurationError(
                "Checkout URL must not contain percent-encoded control characters."
            )
        if any(snippet in lower_cur for snippet in _SECRET_SNIPPETS):
            raise PaymosConfigurationError("Checkout URL must never contain secret credentials.")
        try:
            decoded = unquote(cur, errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosConfigurationError("Checkout URL contains invalid UTF-8 escapes.") from exc
        if decoded == cur:
            break
        cur = decoded

    lower_final = cur.lower()
    if _ENCODED_CONTROL_RE.search(cur) or _DISALLOWED_URL_CHARS_RE.search(cur):
        raise PaymosConfigurationError(
            "Checkout URL must not contain percent-encoded control characters."
        )
    if any(snippet in lower_final for snippet in _SECRET_SNIPPETS):
        raise PaymosConfigurationError("Checkout URL must never contain secret credentials.")

    if not parsed.path or parsed.path == "/":
        raise PaymosConfigurationError("Checkout URL must include an invoice path.")

    return url
