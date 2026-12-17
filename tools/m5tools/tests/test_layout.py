"""Checksum, vector table, and label TSV."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from m5tools.labels import build_rows
from m5tools.layout import VECTORS, byte_sum, hole_end, is_m59, stored_sum

ROOT = Path(__file__).resolve().parents[3]
JAVA_VECTORS = ROOT / "ghidra-extension/src/main/java/m5ghidra/image/M5Vectors.java"
JAVA_SEED = ROOT / "ghidra-extension/ghidra_scripts/M5Seed.java"
JAVA_EXPORT = ROOT / "ghidra-extension/ghidra_scripts/M5Export.java"
PART = "8D0907558"
REFERENCE_BINS = ("8D0907558M-D01.bin", "8D0907558E-D03.bin")


def test_vectors_match_java():
    text = JAVA_VECTORS.read_text(encoding="utf-8")
    seed = JAVA_SEED.read_text(encoding="utf-8")
    export = JAVA_EXPORT.read_text(encoding="utf-8")
    slots = re.findall(
        r'new Slot\((0x[0-9A-Fa-f]+), "([^"]+)", "([^"]+)"\)', text)
    assert [(int(addr, 16), slot, handler) for addr, slot, handler in slots] == VECTORS
    for addr, slot, handler in VECTORS:
        assert slot in seed
        assert handler in seed
        assert f"{addr:04X}" in seed
        assert handler in export
        assert f"{addr:04X}" in export
    assert "VECTOR_Reset" in text
    assert "0x2080" in text
    assert "VECTOR_Reset" in export
    assert '"Main"' not in export


def test_synthetic_sum_round_trip():
    image = bytearray([0xFF]) * 0x40000
    text = b"xx M5.92 yy"
    image[0xBF06:0xBF06 + len(text)] = text
    image[0x3000:0x3006] = bytes.fromhex("001f652001f4")
    assert hole_end(image) == 0x2020
    assert is_m59(image)
    total = byte_sum(image)
    image[0xBF00] = (total >> 8) & 0xFF
    image[0xBF01] = total & 0xFF
    assert stored_sum(image) == byte_sum(image)


def _image_dir(root: Path) -> Path:
    return root / "images" / PART


def reference_images() -> Path:
    """Directory of the two reference bins.

    ``ECU_CORPUS`` is the private corpus and is used alone. Otherwise the
    first existing sibling checkout wins, ending at the public images in
    ghidra-me7-analyzer.
    """
    env = os.environ.get("ECU_CORPUS")
    if env:
        path = _image_dir(Path(env))
        missing = [name for name in REFERENCE_BINS if not (path / name).is_file()]
        if missing:
            pytest.fail(f"ECU_CORPUS={env} is missing {', '.join(missing)}")
        return path
    candidates = (
        ROOT.parent / "ecu-corpus",
        ROOT.parent / "me7-logger" / "ecu-corpus",
        ROOT.parent / "ghidra-me7-analyzer" / "example-corpus",
    )
    for root in candidates:
        path = _image_dir(root)
        if path.is_dir():
            missing = [name for name in REFERENCE_BINS if not (path / name).is_file()]
            if missing:
                pytest.fail(f"{path} is missing {', '.join(missing)}")
            return path
    pytest.skip(
        "reference images not found; clone ../ghidra-me7-analyzer "
        "(example-corpus/images/8D0907558) or set ECU_CORPUS"
    )


def test_reference_images():
    images = reference_images()
    pairs = {
        "8D0907558M-D01.bin": 0xEA31,
        "8D0907558E-D03.bin": 0xEBCD,
    }
    for name, expect in pairs.items():
        image = (images / name).read_bytes()
        assert is_m59(image)
        assert hole_end(image) == 0x2020
        assert byte_sum(image) == expect
        assert stored_sum(image) == expect


def test_labels_from_defs():
    doc = {
        "objects": [{
            "id": "LDRXN",
            "description": "boost",
            "address": "0xA100",
            "rows": 2,
            "cols": 2,
            "data": {"bits": 8},
            "value": {"units": "bar", "description": "boost"},
            "x": {"address": "0xA110", "data": {"bits": 16}},
            "y": None,
        }]
    }
    image = bytearray(b"\xFF" * 0x100)
    image += b"8D0907558M test M5.92"
    rows = build_rows({"objects": doc["objects"]}, bytes(image))
    names = {row["name"] for row in rows}
    assert "LDRXN" in names
    assert "LDRXN_X" in names
    assert "VEC_NMI" in names
    assert "IDENT" in names
    assert "CCB" in names
