#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic ZIP builder and strict plugins.qgis.org validator for Paymos Crypto Payments.

Builds ``dist/paymos_payments-1.0.0.zip`` with a single top-level directory
``paymos_payments/`` containing only clean runtime plugin files (zero
``__pycache__``, ``.pyc``, ``.pyo``, tests, or VCS artifacts).
"""

from __future__ import annotations

import argparse
import ast
import configparser
import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path
from typing import Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
PLUGIN_DIR_NAME = "paymos_payments"
PLUGIN_VERSION = "1.0.0"
DEFAULT_ZIP_NAME = f"{PLUGIN_DIR_NAME}-{PLUGIN_VERSION}.zip"
DIST_DIR = ROOT_DIR / "dist"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

_FORBIDDEN_ARCHIVE_PATTERNS = (
    "__pycache__",
    ".pyc",
    ".pyo",
    ".DS_Store",
    "Thumbs.db",
    ".git",
    ".pytest_cache",
    ".ruff_cache",
)
_REQUIRED_METADATA_KEYS = (
    "name",
    "qgisMinimumVersion",
    "description",
    "version",
    "author",
    "email",
    "about",
    "tracker",
    "repository",
)
_ALLOWED_QGIS_CATEGORIES = frozenset({"Database", "Raster", "Vector", "Web", "Plugins"})
_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_PLUGIN_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STDLIB_MODULES = frozenset(getattr(sys, "stdlib_module_names", ()))


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    if not _VERSION_RE.fullmatch(version_str.strip()):
        raise ValueError(f"Invalid QGIS version format: {version_str!r}")
    return tuple(int(part) for part in version_str.strip().split("."))


def collect_plugin_entries(root_dir: Path = ROOT_DIR) -> list[tuple[str, Path]]:
    """Collect and deterministically sort ``(archive_path, source_file)`` pairs."""
    plugin_root = root_dir / PLUGIN_DIR_NAME
    if not plugin_root.is_dir():
        raise FileNotFoundError(f"Missing QGIS plugin directory: {plugin_root}")

    entries: dict[str, Path] = {}
    for path in sorted(plugin_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root_dir).as_posix()
        parts = path.relative_to(plugin_root).parts
        if any(part.startswith(".") or part in _FORBIDDEN_ARCHIVE_PATTERNS for part in parts):
            continue
        if any(bad in rel for bad in _FORBIDDEN_ARCHIVE_PATTERNS):
            continue
        if path.suffix.lower() in {".pyc", ".pyo"}:
            continue
        entries[rel] = path

    return sorted(entries.items(), key=lambda pair: pair[0])


def _normalize_bytes_for_zip(src_path: Path) -> bytes:
    raw = src_path.read_bytes()
    if src_path.name in {"LICENSE", "metadata.txt"} or src_path.suffix.lower() in {".py", ".txt"}:
        return raw.replace(b"\r\n", b"\n")
    return raw


def build_qgis_zip_bytes(root_dir: Path = ROOT_DIR) -> bytes:
    """Build deterministic QGIS plugin ZIP bytes in memory."""
    entries = collect_plugin_entries(root_dir)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, src_path in entries:
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = 0o644 << 16
            zf.writestr(info, _normalize_bytes_for_zip(src_path))
    return buf.getvalue()


def _check_python_imports(source_text: str, arcname: str, *, pure_stdlib: bool) -> None:
    tree = ast.parse(source_text, filename=arcname)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in {"PyQt5", "PyQt6"}:
                    raise ValueError(
                        f"{arcname} must use qgis.PyQt instead of direct '{top}' import."
                    )
                if pure_stdlib and _STDLIB_MODULES and top not in _STDLIB_MODULES:
                    raise ValueError(
                        f"{arcname} inside core/ must only import Python stdlib (found '{alias.name}')."
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            mod = node.module or ""
            top = mod.split(".", 1)[0]
            if top in {"PyQt5", "PyQt6"}:
                raise ValueError(
                    f"{arcname} must use qgis.PyQt instead of direct '{top}' import."
                )
            if pure_stdlib and _STDLIB_MODULES and top not in _STDLIB_MODULES:
                raise ValueError(
                    f"{arcname} inside core/ must only import Python stdlib (found '{mod}')."
                )


def validate_metadata_text(metadata_text: str) -> dict[str, str]:
    """Validate ``metadata.txt`` against strict ``plugins.qgis.org`` rules."""
    parser = configparser.ConfigParser()
    parser.optionxform = str  # type: ignore[assignment]
    parser.read_string(metadata_text)

    if not parser.has_section("general"):
        raise ValueError("metadata.txt must contain a [general] section.")

    general = dict(parser.items("general"))
    for key in _REQUIRED_METADATA_KEYS:
        if not general.get(key, "").strip():
            raise ValueError(f"metadata.txt missing required [general] key: {key}")

    if general["version"].strip() != PLUGIN_VERSION:
        raise ValueError(
            f"metadata.txt version {general['version']!r} does not match expected {PLUGIN_VERSION!r}."
        )

    min_ver = _parse_version_tuple(general["qgisMinimumVersion"])
    if general.get("qgisMaximumVersion"):
        max_ver = _parse_version_tuple(general["qgisMaximumVersion"])
        if max_ver < min_ver:
            raise ValueError("qgisMaximumVersion must be >= qgisMinimumVersion.")

    category = general.get("category", "").strip()
    if category and category not in _ALLOWED_QGIS_CATEGORIES:
        raise ValueError(
            f"metadata.txt category {category!r} must be one of {sorted(_ALLOWED_QGIS_CATEGORIES)}."
        )

    for bool_key in ("experimental", "deprecated"):
        if bool_key in general and general[bool_key].strip().lower() not in {"true", "false"}:
            raise ValueError(f"metadata.txt '{bool_key}' must be True or False.")

    for url_key in ("tracker", "repository", "homepage"):
        if general.get(url_key) and not general[url_key].strip().startswith("https://"):
            raise ValueError(f"metadata.txt '{url_key}' must use https://.")

    return general


def validate_qgis_zip_bytes(zip_bytes: bytes) -> list[str]:
    """Validate QGIS plugin ZIP archive against ``plugins.qgis.org`` requirements."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise ValueError(f"Corrupt ZIP member: {bad_member}")

        names = zf.namelist()
        if not names:
            raise ValueError("ZIP archive is empty.")
        name_set = set(names)

        top_dirs: set[str] = set()
        for name in names:
            if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                raise ValueError(f"Unsafe path in ZIP archive: {name}")
            if any(bad in name for bad in _FORBIDDEN_ARCHIVE_PATTERNS):
                raise ValueError(f"Forbidden build artifact in ZIP archive: {name}")
            parts = name.split("/")
            if len(parts) < 2:
                raise ValueError(
                    f"QGIS plugin ZIP must place all files inside a single top-level folder (found {name!r})."
                )
            if any(part.startswith(".") for part in parts):
                raise ValueError(f"Hidden dotfile/dotdir not allowed in QGIS plugin ZIP: {name}")
            if parts[1] == "tests" or Path(name).name.startswith("test_"):
                raise ValueError(f"Test files must not be packaged in QGIS plugin ZIP: {name}")
            top_dirs.add(parts[0])

        if top_dirs != {PLUGIN_DIR_NAME}:
            raise ValueError(
                f"Expected single top-level directory '{PLUGIN_DIR_NAME}', found {sorted(top_dirs)}."
            )
        if not _PLUGIN_IDENT_RE.fullmatch(PLUGIN_DIR_NAME):
            raise ValueError(f"Plugin directory name is not a valid Python identifier: {PLUGIN_DIR_NAME}")

        required = (
            f"{PLUGIN_DIR_NAME}/metadata.txt",
            f"{PLUGIN_DIR_NAME}/__init__.py",
            f"{PLUGIN_DIR_NAME}/plugin.py",
            f"{PLUGIN_DIR_NAME}/dialog.py",
            f"{PLUGIN_DIR_NAME}/icon.png",
            f"{PLUGIN_DIR_NAME}/LICENSE",
            f"{PLUGIN_DIR_NAME}/core/__init__.py",
            f"{PLUGIN_DIR_NAME}/core/constants.py",
            f"{PLUGIN_DIR_NAME}/core/errors.py",
            f"{PLUGIN_DIR_NAME}/core/signer.py",
            f"{PLUGIN_DIR_NAME}/core/webhook.py",
            f"{PLUGIN_DIR_NAME}/core/checkout.py",
            f"{PLUGIN_DIR_NAME}/core/client.py",
        )
        for req in required:
            if req not in name_set:
                raise ValueError(f"Missing required plugin file in ZIP: {req}")

        # 1. Validate metadata.txt
        metadata_text = zf.read(f"{PLUGIN_DIR_NAME}/metadata.txt").decode("utf-8")
        general = validate_metadata_text(metadata_text)

        # 2. Validate declared icon exists and is valid PNG
        icon_rel = general.get("icon", "").strip()
        if icon_rel:
            icon_arc = f"{PLUGIN_DIR_NAME}/{icon_rel}"
            if icon_arc not in name_set:
                raise ValueError(f"metadata.txt icon {icon_rel!r} missing from ZIP.")
            icon_bytes = zf.read(icon_arc)
            if not icon_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
                raise ValueError(f"Plugin icon {icon_arc} is not a valid PNG file.")

        # 3. Validate GPLv2 LICENSE text
        license_text = zf.read(f"{PLUGIN_DIR_NAME}/LICENSE").decode("utf-8")
        if "GNU GENERAL PUBLIC LICENSE" not in license_text or "Version 2, June 1991" not in license_text:
            raise ValueError("Plugin LICENSE must contain verbatim GNU GPL Version 2 text.")

        # 4. Validate classFactory(iface) in __init__.py
        init_src = zf.read(f"{PLUGIN_DIR_NAME}/__init__.py").decode("utf-8")
        init_tree = ast.parse(init_src, filename=f"{PLUGIN_DIR_NAME}/__init__.py")
        has_class_factory = any(
            isinstance(node, ast.FunctionDef) and node.name == "classFactory"
            for node in init_tree.body
        )
        if not has_class_factory:
            raise ValueError(f"{PLUGIN_DIR_NAME}/__init__.py must define classFactory(iface).")

        # 5. Validate every .py file syntax and import hygiene
        for name in names:
            if not name.endswith(".py"):
                continue
            src = zf.read(name).decode("utf-8")
            is_core = name.startswith(f"{PLUGIN_DIR_NAME}/core/")
            _check_python_imports(src, name, pure_stdlib=is_core)

        return sorted(names)


def build_qgis_zip(output_path: Optional[Path] = None, *, root_dir: Path = ROOT_DIR) -> Path:
    """Build, validate, and write the deterministic QGIS plugin ZIP to disk."""
    target = output_path if output_path is not None else (root_dir / "dist" / DEFAULT_ZIP_NAME)
    zip_bytes = build_qgis_zip_bytes(root_dir)
    validate_qgis_zip_bytes(zip_bytes)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(zip_bytes)
    return target


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and validate deterministic QGIS 3 plugin ZIP for Paymos Crypto Payments."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DIST_DIR / DEFAULT_ZIP_NAME,
        help=f"Output ZIP path (default: dist/{DEFAULT_ZIP_NAME})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate reproducibility and ZIP hygiene without writing dist output.",
    )
    args = parser.parse_args(argv)

    first = build_qgis_zip_bytes(ROOT_DIR)
    second = build_qgis_zip_bytes(ROOT_DIR)
    if first != second:
        print("ERROR: QGIS plugin ZIP build is not deterministic!", file=sys.stderr)
        return 1

    members = validate_qgis_zip_bytes(first)
    sha256 = hashlib.sha256(first).hexdigest()

    if args.check:
        if args.output.is_file():
            existing = args.output.read_bytes()
            validate_qgis_zip_bytes(existing)
            if existing != first:
                print(
                    f"ERROR: Existing {args.output} differs from fresh deterministic build.",
                    file=sys.stderr,
                )
                return 1
        print(
            f"OK: {PLUGIN_DIR_NAME} {PLUGIN_VERSION} ZIP validated "
            f"({len(first)} bytes, {len(members)} files, sha256={sha256})"
        )
        return 0

    out = build_qgis_zip(args.output, root_dir=ROOT_DIR)
    print(f"Built {out} ({len(first)} bytes, {len(members)} files, sha256={sha256})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
