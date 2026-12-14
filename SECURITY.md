# Security Policy — `qgis-paymos`

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (or consult [Paymos documentation](https://paymos.io/docs/overview)). Do not open public GitHub issues for undisclosed vulnerabilities.

## Security Architecture & Controls

### 1. Zero Third-Party Runtime Dependencies
- All cryptographic signing, offline webhook verification, URL validation, and HTTPS transport live in `paymos_payments/core/` using only Python 3.9+ standard library modules (`hashlib`, `hmac`, `base64`, `urllib.request`, `http.client`, `ssl`, `ipaddress`, `json`).
- No third-party PyPI packages are bundled or required in QGIS.

### 2. Credential Handling in QGIS
- **Password-Masked UI:** API secrets (`sk_live_*` / `sk_test_*`) and webhook signing secrets (`whsec_*`) use masked password input fields (`EchoMode.Password`).
- **Encrypted Storage Priority:** Secrets are stored via QGIS `QgsAuthManager` (`QgsAuthMethodConfig`) when available, saving only the opaque `authcfg` reference in `QgsSettings`. If the QGIS authentication database is unavailable, secrets remain strictly in process memory for the current session and are never written in plaintext to `QgsSettings` or project files.
- **Automatic Redaction:** `redact_secrets()` scrubs explicit credentials and Paymos token patterns (`pk_*`, `rk_*`, `sk_*`, `whsec_*`, `HMAC-SHA256 ...`) across raw, JSON-escaped, Unicode-escaped, and percent-encoded forms in linear `O(N)` time before surfacing errors or logs.

### 3. Transport & Anti-SSRF Hardening
- **Single Canonical Host:** Defaults to `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
- **Strict HTTPS & TLS 1.2+:** Enforces `https://` with `ssl.create_default_context()` and `TLSv1_2` minimum version; cleartext `http://`, private/loopback/link-local/metadata IP ranges, userinfo (`@`), and internal hostnames are rejected fail-closed.
- **Redirect Refusal:** Custom `NoRedirectHandler` refuses all HTTP `3xx` redirects fail-closed so signed `Authorization` headers are never forwarded to another origin.
- **Bounded Responses & Anti-Decompression-Bomb:** Sends `Accept-Encoding: identity` and enforces a strict 4 MiB streaming response byte cap plus wall-clock request timeout.

### 4. Offline Webhook Verification & Hosted Checkout Safety
- **Offline Verification:** `X-Webhook-Signature` verification runs 100% locally over exact raw UTF-8 payload bytes using constant-time `hmac.compare_digest` across all `v1=` candidates and rotated secrets without early-exit timing leaks.
- **Fail-Closed Header Parsing:** Rejects missing/duplicate `t=`, leading-zero timestamps, unknown header keys, uppercase hex signatures, embedded whitespace, malformed entries, and timestamps outside the configurable replay window (default 300s).
- **Strict Checkout Links:** Hosted checkout URLs are constructed exclusively from validated invoice IDs (`^[A-Za-z0-9_-]{1,128}$`) as `https://checkout.paymos.io/invoice/{id}` and verified on `paymos.io` / `*.paymos.io` before opening in the desktop browser.
