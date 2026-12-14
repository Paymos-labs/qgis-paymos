# SPDX-License-Identifier: GPL-2.0-or-later
"""Strict plugins.qgis.org metadata.txt and deterministic ZIP packaging tests."""

from __future__ import annotations

import configparser
import hashlib
import io
import zipfile
from pathlib import Path

import pytest

from scripts.build_qgis_zip import (
    PLUGIN_DIR_NAME,
    PLUGIN_VERSION,
    ROOT_DIR,
    build_qgis_zip,
    build_qgis_zip_bytes,
    validate_metadata_text,
    validate_qgis_zip_bytes,
)


def test_metadata_txt_strict_qgis_repository_compliance() -> None:
    metadata_path = ROOT_DIR / PLUGIN_DIR_NAME / "metadata.txt"
    assert metadata_path.is_file()
    general = validate_metadata_text(metadata_path.read_text(encoding="utf-8"))

    assert general["name"] == "Paymos Crypto Payments"
    assert general["qgisMinimumVersion"] == "3.22"
    assert general["qgisMaximumVersion"] == "3.99"
    assert general["version"] == PLUGIN_VERSION
    assert general["author"] == "Alex Volkov (Paymos Labs)"
    assert general["email"] == "alex@paymos.io"
    assert general["tracker"] == "https://github.com/Paymos-labs/qgis-paymos/issues"
    assert general["repository"] == "https://github.com/Paymos-labs/qgis-paymos"
    assert general["homepage"] == "https://paymos.io/docs/overview"
    assert general["category"] == "Web"
    assert general["icon"] == "icon.png"
    assert general["hasProcessingProvider"] == "no"
    assert general["experimental"] == "False"
    assert general["deprecated"] == "False"
    assert "4 stablecoins (USDT, USDC, USD1, DAI)" in general["about"]
    assert "gold-backed XAUT" in general["about"]
    assert "https://api.paymos.io" in general["about"]


def test_deterministic_qgis_zip_build_and_hygiene(tmp_path: Path) -> None:
    first = build_qgis_zip_bytes(ROOT_DIR)
    second = build_qgis_zip_bytes(ROOT_DIR)
    assert first == second
    assert hashlib.sha256(first).hexdigest() == hashlib.sha256(second).hexdigest()

    members = validate_qgis_zip_bytes(first)
    assert f"{PLUGIN_DIR_NAME}/metadata.txt" in members
    assert f"{PLUGIN_DIR_NAME}/__init__.py" in members
    assert f"{PLUGIN_DIR_NAME}/plugin.py" in members
    assert f"{PLUGIN_DIR_NAME}/dialog.py" in members
    assert f"{PLUGIN_DIR_NAME}/icon.png" in members
    assert f"{PLUGIN_DIR_NAME}/LICENSE" in members
    assert f"{PLUGIN_DIR_NAME}/core/client.py" in members
    assert f"{PLUGIN_DIR_NAME}/core/signer.py" in members
    assert f"{PLUGIN_DIR_NAME}/core/webhook.py" in members
    assert f"{PLUGIN_DIR_NAME}/core/checkout.py" in members
    assert f"{PLUGIN_DIR_NAME}/core/constants.py" in members

    for name in members:
        assert name.startswith(f"{PLUGIN_DIR_NAME}/")
        assert "__pycache__" not in name
        assert not name.endswith(".pyc")
        assert "/tests/" not in name

    written = build_qgis_zip(tmp_path / "paymos_payments-1.0.0.zip", root_dir=ROOT_DIR)
    assert written.read_bytes() == first


def test_validator_rejects_bad_zips_and_bad_imports() -> None:
    good_zip = build_qgis_zip_bytes(ROOT_DIR)

    # 1. Inject __pycache__ file -> rejected
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(good_zip), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr(f"{PLUGIN_DIR_NAME}/__pycache__/plugin.cpython-312.pyc", b"bad")
    with pytest.raises(ValueError, match="Forbidden build artifact"):
        validate_qgis_zip_bytes(buf.getvalue())

    # 2. Direct PyQt5 import in plugin.py -> rejected
    buf2 = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(good_zip), "r") as zin, zipfile.ZipFile(buf2, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == f"{PLUGIN_DIR_NAME}/plugin.py":
                data = b"from PyQt5.QtWidgets import QAction\n" + data
            zout.writestr(item, data)
    with pytest.raises(ValueError, match="qgis.PyQt"):
        validate_qgis_zip_bytes(buf2.getvalue())

    # 3. Third-party import in core/ -> rejected
    buf3 = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(good_zip), "r") as zin, zipfile.ZipFile(buf3, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == f"{PLUGIN_DIR_NAME}/core/checkout.py":
                data = b"import requests\n" + data
            zout.writestr(item, data)
    with pytest.raises(ValueError, match="stdlib"):
        validate_qgis_zip_bytes(buf3.getvalue())

    # 4. Missing required metadata key -> rejected
    with pytest.raises(ValueError, match="missing required"):
        validate_metadata_text("[general]\nname=Incomplete\n")

    # 5. Unescaped '%' triggers configparser interpolation error (matches upstream plugins.qgis.org)
    bad_percent = (ROOT_DIR / PLUGIN_DIR_NAME / "metadata.txt").read_text(encoding="utf-8").replace(
        "zero third-party dependencies", "100% zero third-party dependencies"
    )
    with pytest.raises(configparser.InterpolationSyntaxError):
        validate_metadata_text(bad_percent)
