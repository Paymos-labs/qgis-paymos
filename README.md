# Paymos Crypto Payments for QGIS 3

Official zero-dependency **PyQGIS 3** plugin (`paymos_payments`) integrating the [Paymos](https://paymos.io) Merchant API v1 into **QGIS 3.22–3.99** (PyQt5 and PyQt6 compatible via `qgis.PyQt`).

Built for geospatial publishers, surveyors, cartographers, and GIS consultancies billing clients for commercial datasets, map exports, and spatial analyses in crypto without third-party Python packages.

## Features

- **Create Crypto Invoices from QGIS:** Auto-suggests the active QGIS layer and project name as the order description, prices invoices in all **45 ISO 4217 fiat currencies** (with exact minor-unit validation: 0 decimals for `JPY`, `KRW`, `VND`, `CLP`; 3 decimals for `BHD`, `KWD`; 2 decimals for the remaining 39), and returns validated hosted checkout links (`https://checkout.paymos.io/invoice/{id}`).
- **Invoice Status & Merchant Balances:** Inspect invoice status (`GET /v1/invoices/{id}`), list or cancel invoices, check API server time (`GET /v1/time`), and query asset balances (`GET /v1/balances` with a Payout key `rk_*`).
- **100% Offline Webhook Verification:** Built-in `X-Webhook-Signature` verifier supporting multi-`v1=` headers, multi-secret rotation, strict `t=` replay window checks (default 300s), and constant-time `hmac.compare_digest` over exact UTF-8 payload bytes.
- **Zero External Dependencies:** The entire core (`paymos_payments/core/`) uses only Python 3.9+ standard library modules (`hashlib`, `hmac`, `base64`, `urllib.request`, `ssl`, `ipaddress`, `json`).
- **Hardened Transport & Credential Storage:**
  - Single canonical HTTPS host (`https://api.paymos.io`) shared by Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
  - TLS 1.2+ (`ssl.create_default_context()`), strict anti-SSRF origin checks, `NoRedirectHandler` refusing HTTP 3xx redirects, `Accept-Encoding: identity`, and a 4 MiB streaming response cap.
  - Password-masked secret fields stored in QGIS `QgsAuthManager` when available (otherwise kept in process memory only — never written in plaintext to `QgsSettings`).

## Supported Assets, Networks & Pricing

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset:

- **5 Supported Assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) and **1 gold-backed asset** (`XAUT`, 6 decimal places). See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **13 Mainnet Deposit Networks (11 Withdrawal Networks):** `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` *(deposit-only)*, `SUI` *(deposit-only)*, and `PLASMA`.
- **45 ISO 4217 Fiat Invoicing Currencies:** Priced in fiat with payer asset/network selection at checkout.
- **Pricing:** Standard **1.0%** incoming processing fee per settled transfer (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and no Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Self-Serve Onboarding:** Create a Paymos account and start testing in Sandbox or live in Production without KYC/KYB gating at sign-up. See [Testing & Sandbox](https://paymos.io/docs/testing).

## Installation

### From the Official QGIS Plugin Repository
1. Open **QGIS 3** (`>= 3.22`).
2. Go to **Plugins → Manage and Install Plugins…**.
3. Search for **Paymos Crypto Payments** and click **Install Plugin**.

### From ZIP Release
1. Build or download `paymos_payments-1.0.0.zip`:
   ```bash
   python scripts/build_qgis_zip.py
   ```
2. In QGIS, open **Plugins → Manage and Install Plugins… → Install from ZIP**, select `dist/paymos_payments-1.0.0.zip`, and click **Install Plugin**.

## Usage

Open the plugin from the QGIS toolbar icon or **Web → Paymos Crypto Payments**:

1. **Settings & Time Check Tab:**
   - API host is fixed to `https://api.paymos.io` (use `pk_test_*` + `sk_test_*` for Sandbox or `pk_live_*` + `sk_live_*` for Production; use `rk_live_*` / `rk_test_*` + `sk_*` for `GET /v1/balances`).
   - Enter your Default Project ID (`prj_*`), API Key, API Secret, and optional Webhook Signing Secret (`whsec_*`).
   - Click **Save Settings** and **Test /v1/time** to verify connectivity and clock alignment.
2. **Create Invoice Tab:**
   - The active QGIS layer/project name is pre-filled as the order description.
   - Choose any of the 45 ISO 4217 fiat currencies, enter the amount, and click **Create Invoice**.
   - Copy or open the validated `https://checkout.paymos.io/invoice/{id}` link directly from QGIS, or inspect status by invoice ID.
3. **Verify Webhook Tab:**
   - Paste the `X-Webhook-Signature` header, signing secret(s), and exact raw UTF-8 payload to verify deliveries completely offline. See [Webhook Verification Docs](https://paymos.io/docs/webhooks/verify).

## Pure-Python Core API (Standalone Usage)

`paymos_payments.core` has zero QGIS or Qt imports and can also be used from standalone PyQGIS/Python scripts:

```python
from paymos_payments.core import (
    PaymosClient,
    build_checkout_url,
    verify_webhook_signature,
)

client = PaymosClient(api_key="pk_test_your_key", api_secret="sk_test_your_secret")
invoice = client.create_invoice(
    project_id="prj_your_project",
    amount="125.00",
    currency="USD",
    external_order_id="qgis-parcels-2026",
)
checkout_url = build_checkout_url(invoice["invoice_id"])
```

## Development & Testing

```bash
# Run full test suite (all 20/20 contract.json conformance vectors, crypto, client, packaging & mocked UI)
python -B -m pytest

# Lint with ruff
ruff check .

# Build and verify deterministic plugins.qgis.org ZIP archive
python scripts/build_qgis_zip.py
python scripts/build_qgis_zip.py --check
```

## Links & Documentation

- [Paymos](https://paymos.io)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Pricing](https://paymos.io/pricing)

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
