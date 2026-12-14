# SPDX-License-Identifier: GPL-2.0-or-later
"""Canonical Paymos Merchant API v1 constants for Paymos Crypto Payments (QGIS 3).

Paymos is a custodial crypto payment processor supporting 4 stablecoins
(USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT) across 13 mainnet
deposit networks and 11 mainnet withdrawal networks (NEAR and SUI are
deposit-only), plus 45 ISO 4217 fiat invoicing currencies.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from types import MappingProxyType

PLUGIN_NAME = "paymos-qgis"
PLUGIN_VERSION = "1.0.0"

# Single canonical API host shared by Production (pk_live_*/rk_live_*) and
# Sandbox (pk_test_*/rk_test_*).
API_BASE_URL = "https://api.paymos.io"
CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/"
USER_AGENT = f"{PLUGIN_NAME}/{PLUGIN_VERSION}"

REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
AUTHORIZATION_SCHEME = "HMAC-SHA256"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

# Transport, streaming, and retry bounds.
DEFAULT_TIMEOUT_SECONDS = 20.0
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 120.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap
DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_PARSED_RETRY_AFTER_SECONDS = 86_400.0 * 365

# Webhook verification bounds.
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_WEBHOOK_HEADER_LENGTH = 8_192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_SECRETS = 16

# Max Unix timestamp in seconds (9999-12-31T23:59:59Z).
MAX_PAYMOS_UNIX_TIMESTAMP = 253_402_300_799

# Pagination bounds.
MIN_PAGE_LIMIT = 1
MAX_PAGE_LIMIT = 100

# Canonical Paymos ID prefixes.
PAYMOS_ID_PREFIXES: tuple[str, ...] = (
    "inv_",
    "wdr_",
    "pc_",
    "pcd_",
    "evt_",
    "prj_",
    "price_",
    "whsec_",
)

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = (
    "USDT",
    "USDC",
    "USD1",
    "DAI",
)

# 1 supported gold-backed asset (6 invoice decimal places; never classified as a stablecoin).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_ASSETS: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_ASSET_DECIMALS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# All 13 mainnet deposit networks (canonical Paymos API wire codes).
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# All 11 mainnet withdrawal networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

# Deposit-only networks that do not support withdrawals.
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Exact 45 ISO 4217 fiat currencies mapped to their exact minor-unit decimal precision.
# 0 decimals (4): JPY, KRW, VND, CLP
# 3 decimals (2): BHD, KWD
# 2 decimals (39): remaining supported fiat currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        # Zero-decimal currencies (4)
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        # Three-decimal currencies (2)
        "BHD": 3,
        "KWD": 3,
        # Two-decimal currencies (39)
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

# Ordered 45 ISO 4217 fiat currency codes (USD/EUR/GBP first for UI ergonomics).
FIAT_CURRENCIES: tuple[str, ...] = (
    "USD",
    "EUR",
    "GBP",
    "CHF",
    "CAD",
    "AUD",
    "NZD",
    "JPY",
    "PLN",
    "CZK",
    "DKK",
    "SEK",
    "NOK",
    "HUF",
    "RUB",
    "UAH",
    "GEL",
    "CNY",
    "HKD",
    "KRW",
    "INR",
    "IDR",
    "MYR",
    "PHP",
    "THB",
    "VND",
    "PKR",
    "SGD",
    "BRL",
    "MXN",
    "ARS",
    "CLP",
    "TRY",
    "AED",
    "ILS",
    "NGN",
    "ZAR",
    "BDT",
    "BHD",
    "BMD",
    "KWD",
    "LKR",
    "MMK",
    "SAR",
    "TWD",
)

# All 50 supported invoice currencies (5 crypto assets + 45 ISO 4217 fiat currencies).
SUPPORTED_CURRENCIES: tuple[str, ...] = CRYPTO_ASSETS + FIAT_CURRENCIES

CURRENCY_DECIMALS: Mapping[str, int] = MappingProxyType(
    {**CRYPTO_ASSET_DECIMALS, **FIAT_MINOR_UNITS}
)

# Canonical Paymos invoice statuses (9).
INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

# Canonical Paymos webhook event types (18 total: 9 invoice + 6 withdrawal + 3 payment channel).
INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)

WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)

PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
)

WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS
    + WITHDRAWAL_WEBHOOK_EVENTS
    + PAYMENT_CHANNEL_WEBHOOK_EVENTS
)

_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_ASSET_SET = frozenset(CRYPTO_ASSETS)
_FIAT_CURRENCY_SET = frozenset(FIAT_CURRENCIES)
_SUPPORTED_CURRENCY_SET = frozenset(SUPPORTED_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_DEPOSIT_ONLY_NETWORK_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)

_DECIMAL_PARTS_RE = re.compile(r"^([0-9]+)(?:\.([0-9]+))?$", re.ASCII)


def is_stablecoin(currency: str) -> bool:
    """Return True iff currency is one of the 4 Paymos stablecoins (USDT, USDC, USD1, DAI)."""
    return isinstance(currency, str) and currency.strip().upper() in _STABLECOIN_SET


def is_gold_backed_asset(currency: str) -> bool:
    """Return True iff currency is the Paymos gold-backed asset (XAUT)."""
    return isinstance(currency, str) and currency.strip().upper() in _GOLD_BACKED_SET


def is_crypto_asset(currency: str) -> bool:
    """Return True iff currency is one of the 5 supported Paymos crypto assets."""
    return isinstance(currency, str) and currency.strip().upper() in _CRYPTO_ASSET_SET


def is_fiat_currency(currency: str) -> bool:
    """Return True iff currency is one of the 45 supported ISO 4217 fiat currencies."""
    return isinstance(currency, str) and currency.strip().upper() in _FIAT_CURRENCY_SET


def is_supported_currency(currency: str) -> bool:
    """Return True iff currency is one of the 50 supported Paymos invoice currencies."""
    return isinstance(currency, str) and currency.strip().upper() in _SUPPORTED_CURRENCY_SET


def get_currency_decimals(currency: str) -> int:
    """Return exact decimal precision for a supported Paymos fiat or crypto currency."""
    if not isinstance(currency, str):
        raise ValueError("Currency code must be a string.")
    code = currency.strip().upper()
    if code not in CURRENCY_DECIMALS:
        raise ValueError(
            f"Unsupported currency {currency!r}; expected one of Paymos's 45 ISO 4217 "
            "fiat currencies or 5 crypto assets."
        )
    return CURRENCY_DECIMALS[code]


def validate_currency_amount(amount: str, currency: str) -> str:
    """Validate a positive decimal amount string against the currency's exact decimal precision."""
    if not isinstance(amount, str) or not amount or amount != amount.strip() or not amount.isascii():
        raise ValueError("Amount must be a non-empty ASCII positive decimal string without whitespace.")
    max_decimals = get_currency_decimals(currency)
    code = currency.strip().upper()
    match = _DECIMAL_PARTS_RE.fullmatch(amount)
    if match is None:
        raise ValueError(
            f"Amount {amount!r} must be a positive decimal string (never negative or scientific notation)."
        )
    int_part, frac_part = match.group(1), match.group(2)
    if (len(int_part) > 1 and int_part.startswith("0")) or len(int_part) > 12:
        raise ValueError("Amount must not contain leading zeros or exceed 12 integer digits.")
    if frac_part is not None:
        if max_decimals == 0:
            raise ValueError(
                f"{code} is a zero-decimal currency and does not allow fractional digits."
            )
        if len(frac_part) > max_decimals:
            raise ValueError(f"{code} allows at most {max_decimals} decimal places.")
    if not any(ch in "123456789" for ch in amount):
        raise ValueError("Amount must be strictly greater than zero.")
    try:
        numeric = float(amount)
    except ValueError as exc:
        raise ValueError("Amount must be a valid finite number.") from exc
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError("Amount must be a finite positive number.")
    return amount


def is_deposit_network(network: str) -> bool:
    """Return True iff network is one of the 13 canonical Paymos deposit networks."""
    return isinstance(network, str) and network.strip().upper() in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: str) -> bool:
    """Return True iff network is one of the 11 canonical Paymos withdrawal networks."""
    return isinstance(network, str) and network.strip().upper() in _WITHDRAWAL_NETWORK_SET


def is_deposit_only_network(network: str) -> bool:
    """Return True iff network is deposit-only (NEAR or SUI)."""
    return isinstance(network, str) and network.strip().upper() in _DEPOSIT_ONLY_NETWORK_SET


def is_webhook_event_type(event_type: str) -> bool:
    """Return True iff event_type is one of the 18 canonical Paymos webhook event types."""
    return isinstance(event_type, str) and event_type.strip() in _WEBHOOK_EVENT_SET


def is_invoice_status(status: str) -> bool:
    """Return True iff status is one of the 9 canonical Paymos invoice statuses."""
    return isinstance(status, str) and status.strip() in _INVOICE_STATUS_SET
