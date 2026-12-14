# SPDX-License-Identifier: GPL-2.0-or-later
"""QGIS 3 plugin lifecycle class for Paymos Crypto Payments."""

from __future__ import annotations

import os
from typing import Any, Optional

from qgis.PyQt.QtGui import QIcon

try:
    from qgis.PyQt.QtWidgets import QAction
except ImportError:  # PyQt6 exports QAction from QtGui
    from qgis.PyQt.QtGui import QAction  # type: ignore[no-redef]


def _exec_dialog(dialog: Any) -> Any:
    """Execute a Qt dialog cleanly on both PyQt5 and PyQt6."""
    runner = getattr(dialog, "exec", None) or getattr(dialog, "exec_", None)
    if runner is None:
        raise AttributeError("Dialog object has neither exec() nor exec_()")
    return runner()


class PaymosPaymentsPlugin:
    """QGIS 3 toolbar and Web menu integration for Paymos Crypto Payments."""

    MENU_NAME = "&Paymos Crypto Payments"
    ACTION_TEXT = "Paymos Crypto Payments"

    def __init__(self, iface: Any) -> None:
        self.iface = iface
        self.plugin_dir = os.path.dirname(__file__)
        self.action: Optional[Any] = None
        self.dialog: Optional[Any] = None

    def initGui(self) -> None:  # noqa: N802 (QGIS required camelCase lifecycle hook)
        """Register the toolbar icon and Web menu entry in QGIS."""
        icon_path = os.path.join(self.plugin_dir, "icon.png")
        icon = QIcon(icon_path)
        parent = self.iface.mainWindow() if hasattr(self.iface, "mainWindow") else None

        self.action = QAction(icon, self.ACTION_TEXT, parent)
        if hasattr(self.action, "setStatusTip"):
            self.action.setStatusTip(
                "Create Paymos crypto payment invoices and verify webhooks offline"
            )
        if hasattr(self.action, "setWhatsThis"):
            self.action.setWhatsThis(
                "Paymos Crypto Payments — Merchant API v1 invoicing and webhook verification"
            )
        self.action.triggered.connect(self.run)

        self.iface.addToolBarIcon(self.action)
        self.iface.addPluginToWebMenu(self.MENU_NAME, self.action)

    def unload(self) -> None:
        """Remove the toolbar icon, Web menu entry, and active dialog on plugin unload."""
        if self.dialog is not None:
            if hasattr(self.dialog, "close"):
                self.dialog.close()
            self.dialog = None

        if self.action is not None:
            self.iface.removePluginWebMenu(self.MENU_NAME, self.action)
            self.iface.removeToolBarIcon(self.action)
            self.action = None

    def run(self) -> Any:
        """Open the Paymos Crypto Payments 3-tab dialog."""
        from .dialog import PaymosPaymentsDialog

        parent = self.iface.mainWindow() if hasattr(self.iface, "mainWindow") else None
        self.dialog = PaymosPaymentsDialog(self.iface, parent=parent)
        return _exec_dialog(self.dialog)
