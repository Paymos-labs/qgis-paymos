# SPDX-License-Identifier: GPL-2.0-or-later
"""PyQGIS 3 / Qt dialog (PyQt5 + PyQt6 compatible via ``qgis.PyQt``) for Paymos Crypto Payments.

Provides three tabs:
1. **Create Invoice** — auto-suggests active QGIS layer/project name as order
   description, supports all 45 ISO 4217 fiat currencies, creates invoices via
   ``PaymosClient``, looks up invoice status, and copies/opens validated
   ``https://checkout.paymos.io/invoice/{id}`` links.
2. **Verify Webhook** — 100% offline ``X-Webhook-Signature`` verifier supporting
   dual-``v1=`` headers and secret rotation.
3. **Settings & Time Check** — stores non-secrets in ``QgsSettings`` and secrets
   in ``QgsAuthManager`` (falling back strictly to process memory, never plaintext
   disk), locked to single canonical host ``https://api.paymos.io``, with
   ``GET /v1/time`` and ``GET /v1/balances`` checks.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from typing import Any, Optional

from qgis.PyQt.QtCore import QUrl
from qgis.PyQt.QtGui import QDesktopServices
from qgis.PyQt.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from .core.checkout import build_checkout_url, validate_checkout_url
from .core.client import PaymosClient
from .core.constants import (
    API_BASE_URL,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    is_webhook_event_type,
)
from .core.errors import PaymosError, redact_secrets
from .core.webhook import parse_webhook_event, verify_webhook_signature_detailed

_LOGGER = logging.getLogger(__name__)
_ECHO_MODE_ENUM = getattr(QLineEdit, "EchoMode", None)
_ECHO_PASSWORD = (
    _ECHO_MODE_ENUM.Password
    if _ECHO_MODE_ENUM is not None and hasattr(_ECHO_MODE_ENUM, "Password")
    else getattr(QLineEdit, "Password", 2)
)
_SLUG_RE = re.compile(r"[^a-z0-9]+")

# Process-local session fallback when QGIS AuthManager is unavailable/uninitialized.
# Secrets are NEVER written in plaintext to QgsSettings or QGIS project files.
_SESSION_SECRETS: dict[str, str] = {}


def _slugify(text: str) -> str:
    cleaned = _SLUG_RE.sub("-", text.strip().lower()).strip("-")
    return cleaned[:48] if cleaned else "gis-export"


def _unpack_auth_result(result: Any, fallback_cfg: Any) -> tuple[bool, Any]:
    """Unpack PyQGIS 3 SIP_INOUT 2-tuple ``(bool, QgsAuthMethodConfig)`` or plain ``bool``."""
    if isinstance(result, tuple):
        if len(result) >= 2:
            return bool(result[0]), result[1]
        if len(result) == 1:
            return bool(result[0]), fallback_cfg
        return False, fallback_cfg
    return bool(result), fallback_cfg


def suggest_order_context(iface: Any, *, now_seconds: Optional[int] = None) -> tuple[str, str]:
    """Derive a suggested order description and external_order_id from the active QGIS layer/project."""
    layer_name = ""
    if iface is not None and hasattr(iface, "activeLayer"):
        try:
            layer = iface.activeLayer()
            if layer is not None and hasattr(layer, "name"):
                raw_name = layer.name()
                if isinstance(raw_name, str) and raw_name.strip():
                    layer_name = raw_name.strip()
        except Exception:
            layer_name = ""

    project_name = ""
    try:
        from qgis.core import QgsProject

        project = QgsProject.instance()
        if project is not None:
            for attr in ("title", "baseName"):
                getter = getattr(project, attr, None)
                if callable(getter):
                    candidate = getter()
                    if isinstance(candidate, str) and candidate.strip():
                        project_name = candidate.strip()
                        break
    except Exception:
        project_name = ""

    if layer_name and project_name and layer_name != project_name:
        description = f"{project_name} - {layer_name}"
        slug_base = layer_name
    elif layer_name:
        description = layer_name
        slug_base = layer_name
    elif project_name:
        description = project_name
        slug_base = project_name
    else:
        description = "GIS Dataset Export"
        slug_base = "gis-export"

    ts = int(time.time()) if now_seconds is None else int(now_seconds)
    order_id = f"qgis-{_slugify(slug_base)}-{ts}"
    return description[:120], order_id[:80]


class PaymosCredentialStore:
    """Safe QGIS credential store using ``QgsSettings`` + ``QgsAuthManager``."""

    SETTINGS_PREFIX = "paymos_payments"
    AUTH_CONFIG_NAME = "Paymos Crypto Payments API Credentials"

    def _get_settings(self) -> Optional[Any]:
        try:
            from qgis.core import QgsSettings

            return QgsSettings()
        except Exception:
            return None

    def _get_auth_manager(self) -> Optional[Any]:
        try:
            from qgis.core import QgsApplication

            mgr = QgsApplication.authManager()
            if mgr is None:
                return None
            is_disabled = getattr(mgr, "isDisabled", None)
            if callable(is_disabled) and is_disabled():
                return None
            return mgr
        except Exception:
            return None

    def load(self) -> dict[str, str]:
        """Load non-secret preferences from QgsSettings and secrets from QgsAuthManager/memory."""
        data = {
            "api_key": "",
            "api_secret": _SESSION_SECRETS.get("api_secret", ""),
            "webhook_secret": _SESSION_SECRETS.get("webhook_secret", ""),
            "project_id": "",
            "default_currency": "USD",
            "authcfg_id": "",
        }
        settings = self._get_settings()
        if settings is not None:
            data["api_key"] = str(settings.value(f"{self.SETTINGS_PREFIX}/api_key", "") or "")
            data["project_id"] = str(
                settings.value(f"{self.SETTINGS_PREFIX}/project_id", "") or ""
            )
            currency = str(
                settings.value(f"{self.SETTINGS_PREFIX}/default_currency", "USD") or "USD"
            )
            if currency in FIAT_MINOR_UNITS:
                data["default_currency"] = currency
            data["authcfg_id"] = str(
                settings.value(f"{self.SETTINGS_PREFIX}/authcfg_id", "") or ""
            )

        authcfg_id = data["authcfg_id"]
        if authcfg_id:
            auth_mgr = self._get_auth_manager()
            if auth_mgr is not None:
                try:
                    from qgis.core import QgsAuthMethodConfig

                    cfg = QgsAuthMethodConfig()
                    loaded_ok, loaded_cfg = _unpack_auth_result(
                        auth_mgr.loadAuthenticationConfig(authcfg_id, cfg, True),
                        cfg,
                    )
                    if loaded_ok and loaded_cfg is not None:
                        cfg_map = (
                            loaded_cfg.configMap() if hasattr(loaded_cfg, "configMap") else {}
                        )
                        if isinstance(cfg_map, dict):
                            if cfg_map.get("password"):
                                data["api_secret"] = str(cfg_map["password"])
                            if cfg_map.get("webhook_secret"):
                                data["webhook_secret"] = str(cfg_map["webhook_secret"])
                except Exception:
                    _LOGGER.debug("Paymos: unable to load QGIS authentication configuration")

        return data

    def save(
        self,
        *,
        api_key: str,
        api_secret: str,
        webhook_secret: str,
        project_id: str,
        default_currency: str = "USD",
    ) -> str:
        """Persist non-secrets in QgsSettings and secrets in QgsAuthManager (else memory only).

        Returns a short status note indicating where secrets are held.
        """
        clean_key = api_key.strip()
        clean_secret = api_secret.strip()
        clean_webhook = webhook_secret.strip()
        clean_project = project_id.strip()
        clean_currency = default_currency if default_currency in FIAT_MINOR_UNITS else "USD"

        _SESSION_SECRETS["api_secret"] = clean_secret
        _SESSION_SECRETS["webhook_secret"] = clean_webhook

        settings = self._get_settings()
        existing_authcfg = ""
        if settings is not None:
            settings.setValue(f"{self.SETTINGS_PREFIX}/api_key", clean_key)
            settings.setValue(f"{self.SETTINGS_PREFIX}/project_id", clean_project)
            settings.setValue(f"{self.SETTINGS_PREFIX}/default_currency", clean_currency)
            existing_authcfg = str(
                settings.value(f"{self.SETTINGS_PREFIX}/authcfg_id", "") or ""
            )

        auth_mgr = self._get_auth_manager()
        authcfg_key = f"{self.SETTINGS_PREFIX}/authcfg_id"

        # When both secrets are cleared, purge any stored QGIS auth record so old secrets
        # cannot resurrect on subsequent dialog opens.
        if not clean_secret and not clean_webhook:
            if existing_authcfg:
                if auth_mgr is not None and hasattr(auth_mgr, "removeAuthenticationConfig"):
                    try:
                        auth_mgr.removeAuthenticationConfig(existing_authcfg)
                    except Exception:
                        _LOGGER.debug("Paymos: unable to remove QGIS authentication configuration")
                if settings is not None:
                    if hasattr(settings, "remove"):
                        settings.remove(authcfg_key)
                    else:
                        settings.setValue(authcfg_key, "")
                return "Saved settings. Cleared stored secrets."
            return "Saved non-secret settings (no secrets configured)."

        stored_in_auth_mgr = False
        saved_id = ""
        if auth_mgr is not None:
            try:
                from qgis.core import QgsAuthMethodConfig

                cfg = QgsAuthMethodConfig("Basic")
                cfg.setName(self.AUTH_CONFIG_NAME)
                cfg.setConfig("username", clean_key)
                cfg.setConfig("password", clean_secret)
                cfg.setConfig("webhook_secret", clean_webhook)

                updated = False
                if existing_authcfg and hasattr(auth_mgr, "updateAuthenticationConfig"):
                    cfg.setId(existing_authcfg)
                    upd_ok, upd_cfg = _unpack_auth_result(
                        auth_mgr.updateAuthenticationConfig(cfg),
                        cfg,
                    )
                    if upd_ok:
                        target_cfg = upd_cfg if upd_cfg is not None else cfg
                        cand_id = (
                            str(target_cfg.id() or "")
                            if hasattr(target_cfg, "id")
                            else existing_authcfg
                        )
                        if cand_id:
                            updated = True
                            stored_in_auth_mgr = True
                            saved_id = cand_id

                if not updated:
                    # Either first save or existing_authcfg was stale/deleted in QGIS Auth DB:
                    # clear stale id and store a fresh auth config entry.
                    if hasattr(cfg, "setId"):
                        cfg.setId("")
                    store_ok, store_cfg = _unpack_auth_result(
                        auth_mgr.storeAuthenticationConfig(cfg),
                        cfg,
                    )
                    target_cfg = store_cfg if store_cfg is not None else cfg
                    cand_id = str(target_cfg.id() or "") if hasattr(target_cfg, "id") else ""
                    if store_ok and cand_id:
                        stored_in_auth_mgr = True
                        saved_id = cand_id

                if stored_in_auth_mgr and settings is not None:
                    settings.setValue(authcfg_key, saved_id)
            except Exception:
                stored_in_auth_mgr = False

        if stored_in_auth_mgr:
            return "Saved settings. Secrets stored securely in QGIS Authentication Manager."
        return (
            "Saved non-secret settings. Secrets kept in session memory only "
            "(QGIS Authentication Manager unavailable; never written in plaintext)."
        )


class PaymosPaymentsDialog(QDialog):
    """Three-tab QGIS 3 dialog for Paymos Crypto Payments."""

    def __init__(
        self,
        iface: Any,
        parent: Optional[QWidget] = None,
        *,
        credential_store: Optional[PaymosCredentialStore] = None,
        client_factory: Optional[Callable[[str, str], PaymosClient]] = None,
    ) -> None:
        super().__init__(parent)
        self.iface = iface
        self._store = credential_store if credential_store is not None else PaymosCredentialStore()
        self._client_factory = (
            client_factory
            if client_factory is not None
            else (lambda key, secret: PaymosClient(key, secret, base_url=API_BASE_URL))
        )
        self._last_checkout_url: str = ""

        self.setWindowTitle("Paymos Crypto Payments")
        self.setMinimumWidth(580)

        self.tabs = QTabWidget(self)
        self._build_create_invoice_tab()
        self._build_verify_webhook_tab()
        self._build_settings_tab()

        root_layout = QVBoxLayout(self)
        root_layout.addWidget(self.tabs)
        self.setLayout(root_layout)

        self._load_initial_state()

    # ------------------------------------------------------------------
    # Tab 1: Create Invoice & Status Lookup
    # ------------------------------------------------------------------

    def _build_create_invoice_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.description_edit = QLineEdit(tab)
        self.description_edit.setPlaceholderText("Active QGIS layer or GIS deliverable title")
        form.addRow("Order Description:", self.description_edit)

        self.invoice_project_edit = QLineEdit(tab)
        self.invoice_project_edit.setPlaceholderText("prj_...")
        form.addRow("Project ID:", self.invoice_project_edit)

        self.currency_combo = QComboBox(tab)
        for code in FIAT_CURRENCIES:
            decimals = FIAT_MINOR_UNITS[code]
            self.currency_combo.addItem(f"{code} ({decimals} dp)", code)
        form.addRow("Fiat Currency (45 ISO 4217):", self.currency_combo)

        self.amount_edit = QLineEdit(tab)
        self.amount_edit.setPlaceholderText("e.g. 49.00 (or 5000 for JPY)")
        form.addRow("Amount:", self.amount_edit)

        self.external_order_edit = QLineEdit(tab)
        self.external_order_edit.setPlaceholderText("Unique order reference (idempotency key)")
        form.addRow("External Order ID:", self.external_order_edit)

        self.client_id_edit = QLineEdit(tab)
        self.client_id_edit.setPlaceholderText("Optional customer identifier")
        form.addRow("Client ID (optional):", self.client_id_edit)

        layout.addLayout(form)

        self.create_invoice_btn = QPushButton("Create Invoice", tab)
        self.create_invoice_btn.clicked.connect(self.on_create_invoice)
        layout.addWidget(self.create_invoice_btn)

        url_row = QHBoxLayout()
        self.checkout_url_edit = QLineEdit(tab)
        self.checkout_url_edit.setReadOnly(True)
        self.checkout_url_edit.setPlaceholderText("https://checkout.paymos.io/invoice/{id}")
        url_row.addWidget(self.checkout_url_edit)

        self.copy_url_btn = QPushButton("Copy URL", tab)
        self.copy_url_btn.clicked.connect(self.on_copy_checkout_url)
        url_row.addWidget(self.copy_url_btn)

        self.open_url_btn = QPushButton("Open Checkout", tab)
        self.open_url_btn.clicked.connect(self.on_open_checkout_url)
        url_row.addWidget(self.open_url_btn)
        layout.addLayout(url_row)

        lookup_row = QHBoxLayout()
        self.lookup_invoice_edit = QLineEdit(tab)
        self.lookup_invoice_edit.setPlaceholderText("Invoice ID to inspect (inv_...)")
        lookup_row.addWidget(self.lookup_invoice_edit)
        self.lookup_invoice_btn = QPushButton("Check Status", tab)
        self.lookup_invoice_btn.clicked.connect(self.on_lookup_invoice)
        lookup_row.addWidget(self.lookup_invoice_btn)
        layout.addLayout(lookup_row)

        self.invoice_result_view = QPlainTextEdit(tab)
        self.invoice_result_view.setReadOnly(True)
        layout.addWidget(self.invoice_result_view)

        self.tabs.addTab(tab, "Create Invoice")

    # ------------------------------------------------------------------
    # Tab 2: Verify Webhook (100% Offline)
    # ------------------------------------------------------------------

    def _build_verify_webhook_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.addWidget(
            QLabel(
                "Verify Paymos X-Webhook-Signature headers 100% offline over exact UTF-8 payload bytes.",
                tab,
            )
        )

        form = QFormLayout()
        self.webhook_header_edit = QLineEdit(tab)
        self.webhook_header_edit.setPlaceholderText("t=1700000000,v1=<64-lowercase-hex>")
        form.addRow("X-Webhook-Signature:", self.webhook_header_edit)

        self.webhook_secret_edit = QLineEdit(tab)
        self.webhook_secret_edit.setEchoMode(_ECHO_PASSWORD)
        self.webhook_secret_edit.setPlaceholderText("whsec_...")
        form.addRow("Webhook Secret:", self.webhook_secret_edit)

        self.webhook_secondary_secret_edit = QLineEdit(tab)
        self.webhook_secondary_secret_edit.setEchoMode(_ECHO_PASSWORD)
        self.webhook_secondary_secret_edit.setPlaceholderText("Optional previous secret during rotation")
        form.addRow("Secondary Secret (optional):", self.webhook_secondary_secret_edit)

        self.webhook_tolerance_spin = QSpinBox(tab)
        self.webhook_tolerance_spin.setRange(
            MIN_WEBHOOK_TOLERANCE_SECONDS, MAX_WEBHOOK_TOLERANCE_SECONDS
        )
        self.webhook_tolerance_spin.setValue(DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        form.addRow("Replay Tolerance (seconds):", self.webhook_tolerance_spin)
        layout.addLayout(form)

        layout.addWidget(QLabel("Raw UTF-8 Request Body:", tab))
        self.webhook_body_edit = QPlainTextEdit(tab)
        layout.addWidget(self.webhook_body_edit)

        self.verify_webhook_btn = QPushButton("Verify Signature Offline", tab)
        self.verify_webhook_btn.clicked.connect(self.on_verify_webhook)
        layout.addWidget(self.verify_webhook_btn)

        self.webhook_result_view = QPlainTextEdit(tab)
        self.webhook_result_view.setReadOnly(True)
        layout.addWidget(self.webhook_result_view)

        self.tabs.addTab(tab, "Verify Webhook")

    # ------------------------------------------------------------------
    # Tab 3: Settings & Time Check
    # ------------------------------------------------------------------

    def _build_settings_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.api_host_edit = QLineEdit(tab)
        self.api_host_edit.setText(API_BASE_URL)
        self.api_host_edit.setReadOnly(True)
        form.addRow("API Host (Production & Sandbox):", self.api_host_edit)

        self.settings_project_edit = QLineEdit(tab)
        self.settings_project_edit.setPlaceholderText("prj_...")
        form.addRow("Default Project ID:", self.settings_project_edit)

        self.api_key_edit = QLineEdit(tab)
        self.api_key_edit.setPlaceholderText("pk_test_* / pk_live_* (or rk_* for balances)")
        form.addRow("API Key:", self.api_key_edit)

        self.api_secret_edit = QLineEdit(tab)
        self.api_secret_edit.setEchoMode(_ECHO_PASSWORD)
        self.api_secret_edit.setPlaceholderText("sk_test_* or sk_live_*")
        form.addRow("API Secret:", self.api_secret_edit)

        self.settings_webhook_secret_edit = QLineEdit(tab)
        self.settings_webhook_secret_edit.setEchoMode(_ECHO_PASSWORD)
        self.settings_webhook_secret_edit.setPlaceholderText("whsec_...")
        form.addRow("Default Webhook Secret:", self.settings_webhook_secret_edit)

        layout.addLayout(form)

        btn_row = QHBoxLayout()
        self.save_settings_btn = QPushButton("Save Settings", tab)
        self.save_settings_btn.clicked.connect(self.on_save_settings)
        btn_row.addWidget(self.save_settings_btn)

        self.test_time_btn = QPushButton("Test /v1/time", tab)
        self.test_time_btn.clicked.connect(self.on_test_time)
        btn_row.addWidget(self.test_time_btn)

        self.check_balances_btn = QPushButton("Check /v1/balances", tab)
        self.check_balances_btn.clicked.connect(self.on_check_balances)
        btn_row.addWidget(self.check_balances_btn)
        layout.addLayout(btn_row)

        self.settings_result_view = QPlainTextEdit(tab)
        self.settings_result_view.setReadOnly(True)
        layout.addWidget(self.settings_result_view)

        self.tabs.addTab(tab, "Settings & Time Check")

    # ------------------------------------------------------------------
    # State & Helpers
    # ------------------------------------------------------------------

    def _load_initial_state(self) -> None:
        saved = self._store.load()
        self.api_key_edit.setText(saved["api_key"])
        self.api_secret_edit.setText(saved["api_secret"])
        self.settings_webhook_secret_edit.setText(saved["webhook_secret"])
        self.webhook_secret_edit.setText(saved["webhook_secret"])
        self.settings_project_edit.setText(saved["project_id"])
        self.invoice_project_edit.setText(saved["project_id"])

        default_curr = saved["default_currency"]
        if default_curr in FIAT_CURRENCIES:
            self.currency_combo.setCurrentIndex(FIAT_CURRENCIES.index(default_curr))

        suggested_desc, suggested_order_id = suggest_order_context(self.iface)
        self.description_edit.setText(suggested_desc)
        self.external_order_edit.setText(suggested_order_id)

    def selected_currency(self) -> str:
        data = self.currency_combo.currentData()
        if isinstance(data, str) and data in FIAT_MINOR_UNITS:
            return data
        text = self.currency_combo.currentText().strip()
        code = text.split(" ", 1)[0].upper()
        return code if code in FIAT_MINOR_UNITS else "USD"

    def _active_secrets(self) -> tuple[str, ...]:
        return tuple(
            s
            for s in (
                self.api_secret_edit.text().strip(),
                self.api_key_edit.text().strip(),
                self.webhook_secret_edit.text().strip(),
                self.webhook_secondary_secret_edit.text().strip(),
                self.settings_webhook_secret_edit.text().strip(),
            )
            if s
        )

    def _build_client(self) -> PaymosClient:
        api_key = self.api_key_edit.text().strip()
        api_secret = self.api_secret_edit.text().strip()
        return self._client_factory(api_key, api_secret)

    # ------------------------------------------------------------------
    # Slot Handlers
    # ------------------------------------------------------------------

    def on_create_invoice(self) -> Optional[dict[str, Any]]:
        try:
            client = self._build_client()
            project_id = self.invoice_project_edit.text().strip() or self.settings_project_edit.text().strip()
            amount = self.amount_edit.text().strip()
            currency = self.selected_currency()
            external_order_id = self.external_order_edit.text().strip()
            client_id = self.client_id_edit.text().strip() or None
            description = self.description_edit.text().strip()

            products = None
            if description:
                products = [
                    {
                        "title": description,
                        "quantity": 1,
                        "unit_amount": amount,
                    }
                ]

            invoice = client.create_invoice(
                project_id=project_id,
                amount=amount,
                currency=currency,
                external_order_id=external_order_id,
                client_id=client_id,
                products=products,
            )
            invoice_id = str(invoice.get("invoice_id") or "")
            checkout_url = build_checkout_url(invoice_id)
            self._last_checkout_url = checkout_url
            self.checkout_url_edit.setText(checkout_url)
            self.lookup_invoice_edit.setText(invoice_id)
            self.invoice_result_view.setPlainText(
                f"Invoice created ({invoice.get('status', 'unknown')}):\n"
                f"  Invoice ID:   {invoice_id}\n"
                f"  Checkout URL: {checkout_url}\n"
                f"  Environment:  {'Sandbox' if invoice.get('is_test') else 'Production'}\n"
                f"  Payload:\n{json.dumps(invoice, indent=2, ensure_ascii=False)}"
            )
            return invoice
        except PaymosError as exc:
            self.invoice_result_view.setPlainText(f"Error: {exc}")
            return None
        except Exception as exc:
            self.invoice_result_view.setPlainText(
                f"Error: {redact_secrets(str(exc), self._active_secrets())}"
            )
            return None

    def on_lookup_invoice(self) -> Optional[dict[str, Any]]:
        try:
            client = self._build_client()
            invoice_id = self.lookup_invoice_edit.text().strip()
            invoice = client.get_invoice(invoice_id)
            checkout_url = build_checkout_url(str(invoice.get("invoice_id") or invoice_id))
            self._last_checkout_url = checkout_url
            self.checkout_url_edit.setText(checkout_url)
            self.invoice_result_view.setPlainText(
                f"Invoice status: {invoice.get('status', 'unknown')}\n"
                f"Checkout URL: {checkout_url}\n"
                f"{json.dumps(invoice, indent=2, ensure_ascii=False)}"
            )
            return invoice
        except PaymosError as exc:
            self.invoice_result_view.setPlainText(f"Error: {exc}")
            return None
        except Exception as exc:
            self.invoice_result_view.setPlainText(
                f"Error: {redact_secrets(str(exc), self._active_secrets())}"
            )
            return None

    def on_copy_checkout_url(self) -> bool:
        raw_url = self.checkout_url_edit.text().strip()
        if not raw_url:
            return False
        try:
            validated = validate_checkout_url(raw_url)
        except PaymosError as exc:
            self.invoice_result_view.setPlainText(f"Invalid checkout URL: {exc}")
            return False
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(validated)
            self.invoice_result_view.appendPlainText(f"\nCopied checkout URL: {validated}")
            return True
        return False

    def on_open_checkout_url(self) -> bool:
        raw_url = self.checkout_url_edit.text().strip()
        if not raw_url:
            return False
        try:
            validated = validate_checkout_url(raw_url)
        except PaymosError as exc:
            QMessageBox.warning(self, "Paymos Crypto Payments", f"Invalid checkout URL: {exc}")
            return False
        return bool(QDesktopServices.openUrl(QUrl(validated)))

    def on_verify_webhook(self, *, now_seconds: Optional[int] = None) -> bool:
        header = self.webhook_header_edit.text()
        raw_body = self.webhook_body_edit.toPlainText()
        primary = self.webhook_secret_edit.text().strip()
        secondary = self.webhook_secondary_secret_edit.text().strip()
        tolerance = int(self.webhook_tolerance_spin.value())

        secrets: list[str] = [s for s in (primary, secondary) if s]
        secret_arg: Any = secrets if len(secrets) > 1 else (secrets[0] if secrets else "")
        effective_now = int(time.time()) if now_seconds is None else now_seconds

        res = verify_webhook_signature_detailed(
            raw_body.encode("utf-8"),
            header,
            secret_arg,
            tolerance_seconds=tolerance,
            now_seconds=effective_now,
        )
        if not res.valid:
            self.webhook_result_view.setPlainText(
                f"INVALID ({res.reason}): {res.message}\n"
                f"Timestamp: {res.timestamp}\n"
                f"Skew: {res.skew_seconds}s"
            )
            return False

        lines = [
            "VALID X-Webhook-Signature (verified offline)",
            f"  Timestamp:       {res.timestamp}",
            f"  Skew:            {res.skew_seconds}s",
            f"  Matched v1 idx:  {res.matched_index} of {res.signature_count}",
            f"  Matched secret:  #{res.matched_secret_index}",
        ]
        try:
            event = parse_webhook_event(
                raw_body.encode("utf-8"),
                header,
                secret_arg,
                tolerance_seconds=tolerance,
                now_seconds=effective_now,
            )
            ev_type = event.get("event_type", "")
            known = is_webhook_event_type(str(ev_type))
            lines.append(f"  Event ID:        {event.get('event_id')}")
            lines.append(f"  Event Type:      {ev_type} (canonical={known})")
            lines.append(f"  Schema Version:  {event.get('version')}")
        except PaymosError as exc:
            lines.append(f"  Payload Note:    Signature matched, envelope note: {exc}")

        self.webhook_result_view.setPlainText("\n".join(lines))
        return True

    def on_save_settings(self) -> str:
        note = self._store.save(
            api_key=self.api_key_edit.text(),
            api_secret=self.api_secret_edit.text(),
            webhook_secret=self.settings_webhook_secret_edit.text(),
            project_id=self.settings_project_edit.text(),
            default_currency=self.selected_currency(),
        )
        if self.settings_project_edit.text().strip():
            self.invoice_project_edit.setText(self.settings_project_edit.text().strip())
        self.webhook_secret_edit.setText(self.settings_webhook_secret_edit.text().strip())
        self.settings_result_view.setPlainText(note)
        return note

    def on_test_time(self) -> Optional[dict[str, Any]]:
        try:
            client = self._build_client()
            local_now = int(time.time())
            result = client.get_time()
            server_ts = result.get("server_time") or result.get("timestamp") or result.get("unix")
            skew_text = (
                f"{abs(local_now - int(server_ts))}s"
                if not isinstance(server_ts, bool) and isinstance(server_ts, (int, float))
                else "n/a"
            )
            self.settings_result_view.setPlainText(
                f"OK — Connected to {API_BASE_URL}/v1/time\n"
                f"  Environment: {'Sandbox' if client.is_sandbox else 'Production'} ({client.key_type} key)\n"
                f"  Clock skew:  {skew_text}\n"
                f"  Response:    {json.dumps(result, indent=2, ensure_ascii=False)}"
            )
            return result
        except PaymosError as exc:
            self.settings_result_view.setPlainText(f"Time check failed: {exc}")
            return None
        except Exception as exc:
            self.settings_result_view.setPlainText(
                f"Time check failed: {redact_secrets(str(exc), self._active_secrets())}"
            )
            return None

    def on_check_balances(self) -> Optional[Any]:
        try:
            client = self._build_client()
            balances = client.get_balances()
            self.settings_result_view.setPlainText(
                f"OK — GET {API_BASE_URL}/v1/balances ({client.key_type} key)\n"
                f"{json.dumps(balances, indent=2, ensure_ascii=False)}"
            )
            return balances
        except PaymosError as exc:
            self.settings_result_view.setPlainText(f"Balance check failed: {exc}")
            return None
        except Exception as exc:
            self.settings_result_view.setPlainText(
                f"Balance check failed: {redact_secrets(str(exc), self._active_secrets())}"
            )
            return None
