# SPDX-License-Identifier: GPL-2.0-or-later
"""Paymos Crypto Payments — Official PyQGIS 3 Plugin entry point."""

from __future__ import annotations

from typing import Any


def classFactory(iface: Any) -> Any:  # noqa: N802 (QGIS required camelCase entrypoint)
    """Load the PaymosPaymentsPlugin class for QGIS 3."""
    from .plugin import PaymosPaymentsPlugin

    return PaymosPaymentsPlugin(iface)
