# SPDX-License-Identifier: GPL-2.0-or-later
"""Mocked PyQGIS 3 / qgis.PyQt (PyQt5 & PyQt6) plugin lifecycle and 3-tab dialog tests.

Faithfully mirrors real PyQGIS 3 / SIP conventions:
- PyQt5 ``QLineEdit.EchoMode`` exists as an enum class WITHOUT ``.Password`` while
  ``QLineEdit.Password`` holds the ``EchoMode`` enum instance.
- PyQt6 ``QLineEdit.EchoMode.Password`` holds the ``EchoMode`` enum instance.
- ``QLineEdit.setEchoMode()`` strictly enforces ``isinstance(mode, QLineEdit.EchoMode)``.
- ``QgsAuthManager.storeAuthenticationConfig(cfg)`` and
  ``QgsAuthManager.loadAuthenticationConfig(id, cfg, full)`` return 2-tuples
  ``(bool, QgsAuthMethodConfig)`` (SIP ``SIP_INOUT``), while
  ``updateAuthenticationConfig(cfg)`` returns plain ``bool``.
"""

from __future__ import annotations

import importlib
import sys
import types
from collections.abc import Callable
from typing import Any, Optional

import pytest

from paymos_payments import classFactory
from paymos_payments.core.constants import API_BASE_URL, FIAT_CURRENCIES


def _install_fake_qgis(
    monkeypatch: pytest.MonkeyPatch,
    *,
    pyqt6_style: bool = False,
    auth_manager_enabled: bool = True,
    store_succeeds: bool = True,
) -> dict[str, Any]:
    """Install faithful pure-Python stubs for ``qgis.PyQt.*`` and ``qgis.core``."""
    state: dict[str, Any] = {
        "clipboard": "",
        "opened_urls": [],
        "warnings": [],
        "settings": {},
        "auth_configs": {},
        "auth_removed": [],
        "auth_counter": 0,
        "store_succeeds": store_succeeds,
        "project_title": "Regional Parcel Cadastre 2026",
        "project_base_name": "cadastre_2026",
    }

    class _Signal:
        def __init__(self) -> None:
            self._slots: list[Callable[..., Any]] = []

        def connect(self, fn: Callable[..., Any]) -> None:
            self._slots.append(fn)

        def emit(self, *args: Any, **kwargs: Any) -> None:
            for fn in list(self._slots):
                fn(*args, **kwargs)

    class _QUrl:
        def __init__(self, url: str = "") -> None:
            self._url = url

        def toString(self) -> str:
            return self._url

    class _QIcon:
        def __init__(self, path: str = "") -> None:
            self.path = path

    class _QAction:
        def __init__(self, icon: Any, text: str, parent: Any = None) -> None:
            self.icon = icon
            self.text = text
            self.parent = parent
            self.status_tip = ""
            self.whats_this = ""
            self.triggered = _Signal()

        def setStatusTip(self, tip: str) -> None:
            self.status_tip = tip

        def setWhatsThis(self, text: str) -> None:
            self.whats_this = text

    class _QDesktopServices:
        @staticmethod
        def openUrl(qurl: _QUrl) -> bool:
            state["opened_urls"].append(qurl.toString())
            return True

    class _Clipboard:
        def setText(self, text: str) -> None:
            state["clipboard"] = text

    class _QApplication:
        @staticmethod
        def clipboard() -> _Clipboard:
            return _Clipboard()

    class _QWidget:
        def __init__(self, parent: Any = None) -> None:
            self.parent = parent
            self.layout_obj: Any = None
            self.closed = False

        def setLayout(self, layout: Any) -> None:
            self.layout_obj = layout

        def close(self) -> None:
            self.closed = True

    class _QDialog(_QWidget):
        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self.window_title = ""
            self.min_width = 0
            self.exec_called = False

        def setWindowTitle(self, title: str) -> None:
            self.window_title = title

        def setMinimumWidth(self, width: int) -> None:
            self.min_width = width

        def exec(self) -> int:
            self.exec_called = True
            return 1

    class _Layout:
        def __init__(self, parent: Any = None) -> None:
            self.parent = parent
            self.items: list[Any] = []

        def addWidget(self, w: Any) -> None:
            self.items.append(w)

        def addLayout(self, lay: Any) -> None:
            self.items.append(lay)

        def addRow(self, label: Any, field: Any = None) -> None:
            self.items.append((label, field))

    class _QTabWidget(_QWidget):
        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self.tabs: list[tuple[str, Any]] = []

        def addTab(self, widget: Any, label: str) -> None:
            self.tabs.append((label, widget))

    class _QLabel(_QWidget):
        def __init__(self, text: str = "", parent: Any = None) -> None:
            super().__init__(parent)
            self._text = text

    class _EchoMode(int):
        pass

    if pyqt6_style:
        _EchoMode.Normal = _EchoMode(0)  # type: ignore[attr-defined]
        _EchoMode.Password = _EchoMode(2)  # type: ignore[attr-defined]

    class _QLineEdit(_QWidget):
        EchoMode = _EchoMode
        if not pyqt6_style:
            Normal = _EchoMode(0)
            Password = _EchoMode(2)

        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self._text = ""
            self.placeholder = ""
            self.read_only = False
            self.echo_mode: _EchoMode = _EchoMode(0)

        def setText(self, text: str) -> None:
            self._text = str(text)

        def text(self) -> str:
            return self._text

        def setPlaceholderText(self, text: str) -> None:
            self.placeholder = text

        def setReadOnly(self, val: bool) -> None:
            self.read_only = val

        def setEchoMode(self, mode: Any) -> None:
            if not isinstance(mode, _QLineEdit.EchoMode):
                raise TypeError(
                    f"setEchoMode() requires QLineEdit.EchoMode, got {type(mode).__name__}"
                )
            self.echo_mode = mode

    class _QPlainTextEdit(_QWidget):
        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self._text = ""
            self.read_only = False

        def setReadOnly(self, val: bool) -> None:
            self.read_only = val

        def setPlainText(self, text: str) -> None:
            self._text = str(text)

        def appendPlainText(self, text: str) -> None:
            self._text = f"{self._text}\n{text}" if self._text else str(text)

        def toPlainText(self) -> str:
            return self._text

    class _QPushButton(_QWidget):
        def __init__(self, text: str = "", parent: Any = None) -> None:
            super().__init__(parent)
            self.label = text
            self.clicked = _Signal()

    class _QComboBox(_QWidget):
        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self.items: list[tuple[str, Any]] = []
            self._idx = 0

        def addItem(self, text: str, data: Any = None) -> None:
            self.items.append((text, data))

        def setCurrentIndex(self, idx: int) -> None:
            self._idx = idx

        def currentData(self) -> Any:
            return self.items[self._idx][1] if self.items else None

        def currentText(self) -> str:
            return self.items[self._idx][0] if self.items else ""

        def count(self) -> int:
            return len(self.items)

    class _QSpinBox(_QWidget):
        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self._val = 0
            self._min = 0
            self._max = 100

        def setRange(self, lo: int, hi: int) -> None:
            self._min, self._max = lo, hi

        def setValue(self, val: int) -> None:
            self._val = val

        def value(self) -> int:
            return self._val

    class _QMessageBox:
        @staticmethod
        def warning(parent: Any, title: str, message: str) -> None:
            state["warnings"].append((title, message))

    class _QgsSettings:
        def value(self, key: str, default: Any = "") -> Any:
            return state["settings"].get(key, default)

        def setValue(self, key: str, val: Any) -> None:
            state["settings"][key] = val

        def remove(self, key: str) -> None:
            state["settings"].pop(key, None)

    class _QgsAuthMethodConfig:
        def __init__(self, method: str = "Basic") -> None:
            self._method = method
            self._id = ""
            self._name = ""
            self._map: dict[str, str] = {}

        def id(self) -> str:
            return self._id

        def setId(self, cfg_id: str) -> None:
            self._id = cfg_id

        def setName(self, name: str) -> None:
            self._name = name

        def setConfig(self, k: str, v: str) -> None:
            self._map[k] = v

        def configMap(self) -> dict[str, str]:
            return dict(self._map)

    class _QgsAuthManager:
        def isDisabled(self) -> bool:
            return not auth_manager_enabled

        def storeAuthenticationConfig(
            self, cfg: _QgsAuthMethodConfig
        ) -> tuple[bool, _QgsAuthMethodConfig]:
            # Mimics real PyQGIS 3 SIP_INOUT returning a 2-tuple (ok, cfg_out).
            out = _QgsAuthMethodConfig(cfg._method)
            out.setName(cfg._name)
            for k, v in cfg.configMap().items():
                out.setConfig(k, v)
            if not state["store_succeeds"]:
                return (False, out)
            state["auth_counter"] += 1
            new_id = cfg.id() or f"pmcfg{state['auth_counter']:02d}"
            out.setId(new_id)
            state["auth_configs"][new_id] = out.configMap()
            return (True, out)

        def updateAuthenticationConfig(self, cfg: _QgsAuthMethodConfig) -> bool:
            # Real PyQGIS 3 returns plain bool; fails if id does not exist.
            cfg_id = cfg.id()
            if not cfg_id or cfg_id not in state["auth_configs"]:
                return False
            state["auth_configs"][cfg_id] = cfg.configMap()
            return True

        def loadAuthenticationConfig(
            self, cfg_id: str, cfg: _QgsAuthMethodConfig, full: bool = True
        ) -> tuple[bool, _QgsAuthMethodConfig]:
            # Mimics real PyQGIS 3 SIP_INOUT returning a populated copy in (ok, cfg_out).
            out = _QgsAuthMethodConfig()
            if cfg_id not in state["auth_configs"]:
                return (False, out)
            out.setId(cfg_id)
            for k, v in state["auth_configs"][cfg_id].items():
                out.setConfig(k, v)
            return (True, out)

        def removeAuthenticationConfig(self, cfg_id: str) -> bool:
            state["auth_removed"].append(cfg_id)
            return state["auth_configs"].pop(cfg_id, None) is not None

    class _QgsApplication:
        @staticmethod
        def authManager() -> _QgsAuthManager:
            return _QgsAuthManager()

    class _QgsProject:
        @staticmethod
        def instance() -> Any:
            return types.SimpleNamespace(
                title=lambda: state["project_title"],
                baseName=lambda: state["project_base_name"],
            )

    qgis_mod = types.ModuleType("qgis")
    pyqt_mod = types.ModuleType("qgis.PyQt")
    qtcore_mod = types.ModuleType("qgis.PyQt.QtCore")
    qtgui_mod = types.ModuleType("qgis.PyQt.QtGui")
    qtwidgets_mod = types.ModuleType("qgis.PyQt.QtWidgets")
    core_mod = types.ModuleType("qgis.core")

    qtcore_mod.QUrl = _QUrl  # type: ignore[attr-defined]
    qtgui_mod.QIcon = _QIcon  # type: ignore[attr-defined]
    qtgui_mod.QDesktopServices = _QDesktopServices  # type: ignore[attr-defined]
    if pyqt6_style:
        qtgui_mod.QAction = _QAction  # type: ignore[attr-defined]
    else:
        qtwidgets_mod.QAction = _QAction  # type: ignore[attr-defined]

    qtwidgets_mod.QApplication = _QApplication  # type: ignore[attr-defined]
    qtwidgets_mod.QComboBox = _QComboBox  # type: ignore[attr-defined]
    qtwidgets_mod.QDialog = _QDialog  # type: ignore[attr-defined]
    qtwidgets_mod.QFormLayout = _Layout  # type: ignore[attr-defined]
    qtwidgets_mod.QHBoxLayout = _Layout  # type: ignore[attr-defined]
    qtwidgets_mod.QLabel = _QLabel  # type: ignore[attr-defined]
    qtwidgets_mod.QLineEdit = _QLineEdit  # type: ignore[attr-defined]
    qtwidgets_mod.QMessageBox = _QMessageBox  # type: ignore[attr-defined]
    qtwidgets_mod.QPlainTextEdit = _QPlainTextEdit  # type: ignore[attr-defined]
    qtwidgets_mod.QPushButton = _QPushButton  # type: ignore[attr-defined]
    qtwidgets_mod.QSpinBox = _QSpinBox  # type: ignore[attr-defined]
    qtwidgets_mod.QTabWidget = _QTabWidget  # type: ignore[attr-defined]
    qtwidgets_mod.QVBoxLayout = _Layout  # type: ignore[attr-defined]
    qtwidgets_mod.QWidget = _QWidget  # type: ignore[attr-defined]

    core_mod.QgsSettings = _QgsSettings  # type: ignore[attr-defined]
    core_mod.QgsApplication = _QgsApplication  # type: ignore[attr-defined]
    core_mod.QgsAuthMethodConfig = _QgsAuthMethodConfig  # type: ignore[attr-defined]
    core_mod.QgsProject = _QgsProject  # type: ignore[attr-defined]

    qgis_mod.PyQt = pyqt_mod  # type: ignore[attr-defined]
    qgis_mod.core = core_mod  # type: ignore[attr-defined]
    pyqt_mod.QtCore = qtcore_mod  # type: ignore[attr-defined]
    pyqt_mod.QtGui = qtgui_mod  # type: ignore[attr-defined]
    pyqt_mod.QtWidgets = qtwidgets_mod  # type: ignore[attr-defined]

    for mod_name, mod in (
        ("qgis", qgis_mod),
        ("qgis.PyQt", pyqt_mod),
        ("qgis.PyQt.QtCore", qtcore_mod),
        ("qgis.PyQt.QtGui", qtgui_mod),
        ("qgis.PyQt.QtWidgets", qtwidgets_mod),
        ("qgis.core", core_mod),
    ):
        monkeypatch.setitem(sys.modules, mod_name, mod)

    # Clear cached plugin/dialog modules so each test binds cleanly to active PyQt5/PyQt6 stubs
    for cached in ("paymos_payments.plugin", "paymos_payments.dialog"):
        monkeypatch.delitem(sys.modules, cached, raising=False)

    return state


class _FakeIface:
    def __init__(self, active_layer_name: Optional[str] = "Parcels_2026") -> None:
        self._active_layer_name = active_layer_name
        self.toolbar_icons: list[Any] = []
        self.web_menu_items: list[tuple[str, Any]] = []

    def mainWindow(self) -> Any:
        return None

    def activeLayer(self) -> Any:
        if self._active_layer_name is None:
            return None
        return types.SimpleNamespace(name=lambda: self._active_layer_name)

    def addToolBarIcon(self, action: Any) -> None:
        self.toolbar_icons.append(action)

    def removeToolBarIcon(self, action: Any) -> None:
        self.toolbar_icons.remove(action)

    def addPluginToWebMenu(self, menu: str, action: Any) -> None:
        self.web_menu_items.append((menu, action))

    def removePluginWebMenu(self, menu: str, action: Any) -> None:
        self.web_menu_items.remove((menu, action))


@pytest.mark.parametrize("pyqt6_style", [False, True], ids=["PyQt5", "PyQt6"])
def test_plugin_lifecycle_initgui_run_unload(
    monkeypatch: pytest.MonkeyPatch, pyqt6_style: bool
) -> None:
    _install_fake_qgis(monkeypatch, pyqt6_style=pyqt6_style)
    iface = _FakeIface()

    plugin = classFactory(iface)
    plugin.initGui()
    assert len(iface.toolbar_icons) == 1
    assert len(iface.web_menu_items) == 1
    assert iface.web_menu_items[0][0] == "&Paymos Crypto Payments"
    assert plugin.action is not None
    assert plugin.action.icon.path.endswith("icon.png")

    # Triggering the action opens and executes the 3-tab dialog cleanly under PyQt5 & PyQt6
    plugin.action.triggered.emit()
    assert plugin.dialog is not None
    assert plugin.dialog.exec_called is True
    assert len(plugin.dialog.tabs.tabs) == 3

    from qgis.PyQt.QtWidgets import QLineEdit

    for secret_edit in (
        plugin.dialog.api_secret_edit,
        plugin.dialog.webhook_secret_edit,
        plugin.dialog.webhook_secondary_secret_edit,
        plugin.dialog.settings_webhook_secret_edit,
    ):
        assert isinstance(secret_edit.echo_mode, QLineEdit.EchoMode)
        assert int(secret_edit.echo_mode) == 2

    # Unloading cleans up toolbar, Web menu, and dialog
    plugin.unload()
    assert iface.toolbar_icons == []
    assert iface.web_menu_items == []
    assert plugin.action is None
    assert plugin.dialog is None


def test_dialog_three_tabs_workflows_and_secret_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _install_fake_qgis(monkeypatch, pyqt6_style=True, auth_manager_enabled=True)
    dialog_mod = importlib.import_module("paymos_payments.dialog")
    iface = _FakeIface("Cadastral_Boundary_Layer")

    calls: list[tuple[str, Any]] = []

    class _FakeClient:
        key_type = "payment"
        is_sandbox = True

        def create_invoice(self, **kwargs: Any) -> dict[str, Any]:
            calls.append(("create_invoice", kwargs))
            return {
                "invoice_id": "inv_qgis_demo_1",
                "project_id": kwargs["project_id"],
                "status": "awaiting_client",
                "is_test": True,
            }

        def get_invoice(self, invoice_id: str) -> dict[str, Any]:
            calls.append(("get_invoice", invoice_id))
            return {"invoice_id": invoice_id, "status": "paid", "is_test": True}

        def get_time(self) -> dict[str, Any]:
            calls.append(("get_time", None))
            return {"server_time": 1700000000}

        def get_balances(self) -> list[dict[str, str]]:
            calls.append(("get_balances", None))
            return [{"currency": "USDT", "available": "50.00", "on_hold": "0.00"}]

    dlg = dialog_mod.PaymosPaymentsDialog(
        iface,
        client_factory=lambda key, secret: _FakeClient(),
    )

    # Verify 3 tabs, 45 fiat currencies, password-masked secret fields, fixed API host
    assert [title for title, _ in dlg.tabs.tabs] == [
        "Create Invoice",
        "Verify Webhook",
        "Settings & Time Check",
    ]
    assert dlg.currency_combo.count() == 45
    assert [data for _, data in dlg.currency_combo.items] == list(FIAT_CURRENCIES)
    assert dlg.api_host_edit.text() == API_BASE_URL
    assert dlg.api_host_edit.read_only is True
    assert int(dlg.api_secret_edit.echo_mode) == 2
    assert "Cadastral_Boundary_Layer" in dlg.description_edit.text()

    # Tab 3: Save Settings (real PyQGIS 2-tuple storeAuthenticationConfig; NEVER plaintext QgsSettings!)
    dlg.api_key_edit.setText("pk_test_gis_key")
    dlg.api_secret_edit.setText("sk_test_gis_secret")
    dlg.settings_webhook_secret_edit.setText("whsec_gis_hook")
    dlg.settings_project_edit.setText("prj_gis_1")
    save_note = dlg.on_save_settings()
    assert "Authentication Manager" in save_note
    assert state["settings"]["paymos_payments/api_key"] == "pk_test_gis_key"
    assert state["settings"]["paymos_payments/authcfg_id"] == "pmcfg01"
    assert "sk_test_gis_secret" not in str(state["settings"])
    assert "whsec_gis_hook" not in str(state["settings"])
    assert state["auth_configs"]["pmcfg01"]["password"] == "sk_test_gis_secret"

    # Reload via fresh store after clearing session cache -> must unpack (True, cfg_out) tuple!
    dialog_mod._SESSION_SECRETS["api_secret"] = ""
    dialog_mod._SESSION_SECRETS["webhook_secret"] = ""
    reloaded = dialog_mod.PaymosCredentialStore().load()
    assert reloaded["api_secret"] == "sk_test_gis_secret"
    assert reloaded["webhook_secret"] == "whsec_gis_hook"

    # Tab 3: Test /v1/time & /v1/balances
    assert dlg.on_test_time() == {"server_time": 1700000000}
    assert "https://api.paymos.io/v1/time" in dlg.settings_result_view.toPlainText()
    assert dlg.on_check_balances() == [{"currency": "USDT", "available": "50.00", "on_hold": "0.00"}]

    # Tab 1: Create Invoice, Copy URL, Open Checkout, Check Status
    dlg.amount_edit.setText("199.50")
    inv = dlg.on_create_invoice()
    assert inv is not None
    assert dlg.checkout_url_edit.text() == "https://checkout.paymos.io/invoice/inv_qgis_demo_1"
    assert dlg.on_copy_checkout_url() is True
    assert state["clipboard"] == "https://checkout.paymos.io/invoice/inv_qgis_demo_1"
    assert dlg.on_open_checkout_url() is True
    assert state["opened_urls"] == ["https://checkout.paymos.io/invoice/inv_qgis_demo_1"]
    status_res = dlg.on_lookup_invoice()
    assert status_res is not None and status_res["status"] == "paid"

    # Tab 2: Verify Webhook 100% offline with canonical contract.json vector
    dlg.webhook_header_edit.setText(
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )
    dlg.webhook_secret_edit.setText("whsec_test_secret")
    dlg.webhook_body_edit.setPlainText(
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    assert dlg.on_verify_webhook(now_seconds=1700000000) is True
    assert "VALID X-Webhook-Signature" in dlg.webhook_result_view.toPlainText()
    assert "invoice.paid" in dlg.webhook_result_view.toPlainText()

    # Tampered body fails closed in UI
    dlg.webhook_body_edit.setPlainText('{"tampered":true}')
    assert dlg.on_verify_webhook(now_seconds=1700000000) is False
    assert "INVALID (signature_mismatch)" in dlg.webhook_result_view.toPlainText()


def test_auth_manager_tuple_failure_never_persists_authcfg_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CRITICAL-1: (False, cfg) tuple return must NOT be treated as truthy!"""
    state = _install_fake_qgis(
        monkeypatch, pyqt6_style=False, auth_manager_enabled=True, store_succeeds=False
    )
    dialog_mod = importlib.import_module("paymos_payments.dialog")

    store = dialog_mod.PaymosCredentialStore()
    note = store.save(
        api_key="pk_test_fail",
        api_secret="sk_test_SecretOnFail",
        webhook_secret="whsec_HookOnFail",
        project_id="prj_fail",
    )
    assert "session memory only" in note
    assert "paymos_payments/authcfg_id" not in state["settings"]
    assert state["auth_configs"] == {}
    assert "sk_test_SecretOnFail" not in str(state["settings"])

    # Also verify load() safely handles (False, cfg) when authcfg_id is missing in Auth DB
    state["settings"]["paymos_payments/authcfg_id"] = "nonexistent_id"
    dialog_mod._SESSION_SECRETS["api_secret"] = ""
    dialog_mod._SESSION_SECRETS["webhook_secret"] = ""
    loaded = store.load()
    assert loaded["api_secret"] == ""
    assert loaded["webhook_secret"] == ""


def test_stale_authcfg_falls_back_to_store_on_update_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HIGH-3: Stale authcfg_id whose updateAuthenticationConfig returns False falls back cleanly."""
    state = _install_fake_qgis(monkeypatch, pyqt6_style=False, auth_manager_enabled=True)
    dialog_mod = importlib.import_module("paymos_payments.dialog")
    store = dialog_mod.PaymosCredentialStore()

    # Seed settings with a stale authcfg_id that was deleted from QGIS Auth DB
    state["settings"]["paymos_payments/authcfg_id"] = "deleted_cfg_id"

    note = store.save(
        api_key="pk_test_recover",
        api_secret="sk_test_RecoveredSecret",
        webhook_secret="whsec_RecoveredHook",
        project_id="prj_recover",
    )
    assert "Authentication Manager" in note
    new_id = state["settings"]["paymos_payments/authcfg_id"]
    assert new_id == "pmcfg01"
    assert new_id != "deleted_cfg_id"
    assert state["auth_configs"][new_id]["password"] == "sk_test_RecoveredSecret"

    # Reload from fresh Auth DB (empty session cache) succeeds with new ID
    dialog_mod._SESSION_SECRETS["api_secret"] = ""
    dialog_mod._SESSION_SECRETS["webhook_secret"] = ""
    reloaded = store.load()
    assert reloaded["api_secret"] == "sk_test_RecoveredSecret"
    assert reloaded["webhook_secret"] == "whsec_RecoveredHook"


def test_clearing_secrets_removes_auth_config_and_prevents_resurrection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MEDIUM-1: Saving empty secrets removes auth record and clears authcfg_id."""
    state = _install_fake_qgis(monkeypatch, pyqt6_style=True, auth_manager_enabled=True)
    dialog_mod = importlib.import_module("paymos_payments.dialog")
    store = dialog_mod.PaymosCredentialStore()

    store.save(
        api_key="pk_test_clear",
        api_secret="sk_test_ToBeCleared",
        webhook_secret="whsec_ToBeCleared",
        project_id="prj_clear",
    )
    assert state["settings"]["paymos_payments/authcfg_id"] == "pmcfg01"
    assert "pmcfg01" in state["auth_configs"]

    # Clear both secrets and save again
    note = store.save(
        api_key="pk_test_clear",
        api_secret="",
        webhook_secret="",
        project_id="prj_clear",
    )
    assert "Cleared stored secrets" in note
    assert state["auth_removed"] == ["pmcfg01"]
    assert "pmcfg01" not in state["auth_configs"]
    assert "paymos_payments/authcfg_id" not in state["settings"]

    # Reopening a fresh dialog / store must NOT resurrect cleared secrets
    reopened = dialog_mod.PaymosPaymentsDialog(_FakeIface())
    assert reopened.api_secret_edit.text() == ""
    assert reopened.settings_webhook_secret_edit.text() == ""
    assert reopened.webhook_secret_edit.text() == ""


def test_open_checkout_url_blocks_unsafe_schemes_and_third_party_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LOW-2: UI openUrl refuses javascript:, file://, and non-Paymos hosts."""
    state = _install_fake_qgis(monkeypatch, pyqt6_style=True, auth_manager_enabled=False)
    dialog_mod = importlib.import_module("paymos_payments.dialog")
    dlg = dialog_mod.PaymosPaymentsDialog(_FakeIface())

    for dangerous_url in (
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://evil.example/invoice/inv_1",
        "http://checkout.paymos.io/invoice/inv_1",
    ):
        dlg.checkout_url_edit.setText(dangerous_url)
        assert dlg.on_open_checkout_url() is False

    assert state["opened_urls"] == []
    assert len(state["warnings"]) == 4


def test_verify_webhook_pins_single_timestamp_across_verify_and_parse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LOW-2: on_verify_webhook samples time.time() once so boundary second cannot race."""
    _install_fake_qgis(monkeypatch, pyqt6_style=True, auth_manager_enabled=False)
    dialog_mod = importlib.import_module("paymos_payments.dialog")
    dlg = dialog_mod.PaymosPaymentsDialog(_FakeIface())

    # Clock returns 1700000300 (exactly at 300s boundary) on call 1, and 1700000301 (301s, expired)
    # on any subsequent call. Because on_verify_webhook pins effective_now once, both calls succeed!
    ticks = iter([1700000300.0, 1700000301.0, 1700000302.0])
    monkeypatch.setattr("paymos_payments.dialog.time.time", lambda: next(ticks))

    dlg.webhook_header_edit.setText(
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )
    dlg.webhook_secret_edit.setText("whsec_test_secret")
    dlg.webhook_body_edit.setPlainText(
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    assert dlg.on_verify_webhook() is True
    output = dlg.webhook_result_view.toPlainText()
    assert "VALID X-Webhook-Signature" in output
    assert "Event ID:        evt_123" in output
    assert "Payload Note:" not in output


def test_credential_store_never_writes_plaintext_when_auth_manager_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _install_fake_qgis(monkeypatch, pyqt6_style=False, auth_manager_enabled=False)
    dialog_mod = importlib.import_module("paymos_payments.dialog")

    store = dialog_mod.PaymosCredentialStore()
    note = store.save(
        api_key="pk_test_mem",
        api_secret="sk_test_MemoryOnlySecret",
        webhook_secret="whsec_MemoryOnlyHook",
        project_id="prj_mem",
    )
    assert "session memory only" in note
    assert "sk_test_MemoryOnlySecret" not in str(state["settings"])
    assert "whsec_MemoryOnlyHook" not in str(state["settings"])
    loaded = store.load()
    assert loaded["api_key"] == "pk_test_mem"
    assert loaded["api_secret"] == "sk_test_MemoryOnlySecret"
    assert loaded["webhook_secret"] == "whsec_MemoryOnlyHook"
