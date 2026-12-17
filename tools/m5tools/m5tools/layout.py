"""Bank 0 addresses and the M5.9.2 byte sum, shared by m5probe and m5labels.

``VECTORS`` matches ``m5ghidra.image.M5Vectors``. The byte sum matches
NefMoto ``FirstWakeFlash.M38M59ByteSum``. ``hole_end`` scans the file for
the ``ADD #0x100`` or ``ADD #0x120`` that sizes the third checksum hole,
allowing a short gap after the ``#0x1F00`` compare. The analyzer needle
``csum_hole_end`` requires the fixed prefix in ``patterns/m5-core.yaml``
and wildcards the low byte of that ``ADD``. It does not allow the gap.
"""

from __future__ import annotations

BANK = 0x10000
FLASH_BASE = 0x200
SIZE_128K = 0x20000
SIZE_256K = 0x40000
SUMMARY = 0xBF00
IDENT = 0xBF06
IDENT_END = 0xBF7A
HOLE_400 = 0x400
HOLE_1B00 = 0x1B00
HOLE_1F00 = 0x1F00
RESET = 0x2080
CCB = 0x2018

# address, slot label, handler name
VECTORS = [
    (0x2000, "VEC_TimerOverflow", "VECTOR_TimerOverflow"),
    (0x2002, "VEC_ADComplete", "VECTOR_ADComplete"),
    (0x2004, "VEC_HSIData", "VECTOR_HSIData"),
    (0x2006, "VEC_HSO", "VECTOR_HSO"),
    (0x2008, "VEC_HSI0", "VECTOR_HSI0"),
    (0x200A, "VEC_SoftwareTimer", "VECTOR_SoftwareTimer"),
    (0x200C, "VEC_SerialPort", "VECTOR_SerialPort"),
    (0x200E, "VEC_ExtInt", "VECTOR_ExtInt"),
    (0x2010, "VEC_Trap", "VECTOR_Trap"),
    (0x2012, "VEC_UnimplementedOpcode", "VECTOR_UnimplementedOpcode"),
    (0x2030, "VEC_Transmit", "VECTOR_Transmit"),
    (0x2032, "VEC_Receive", "VECTOR_Receive"),
    (0x2034, "VEC_HSIFIFO4", "VECTOR_HSIFIFO4"),
    (0x2036, "VEC_Timer2Capture", "VECTOR_Timer2Capture"),
    (0x2038, "VEC_Timer2Overflow", "VECTOR_Timer2Overflow"),
    (0x203A, "VEC_ExtInt1", "VECTOR_ExtInt1"),
    (0x203C, "VEC_HSIFIFOFull", "VECTOR_HSIFIFOFull"),
    (0x203E, "VEC_NMI", "VECTOR_NMI"),
]


def ident(image: bytes) -> str:
    """Printable prefix of the ident block, up to the first NUL."""
    raw = ident_window(image)
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    return raw.decode("ascii", errors="replace")


def ident_window(image: bytes) -> bytes:
    if len(image) < IDENT_END:
        return b""
    return image[IDENT:IDENT_END]


def is_m59(image: bytes) -> bool:
    if len(image) not in (SIZE_128K, SIZE_256K):
        return False
    window = ident_window(image)
    # 8D0907558E stores M3.82 in this block and still uses this map and byte sum.
    return b"M5.9" in window or b"M3.8" in window


def hole_end(image: bytes) -> int:
    limit = len(image) - 4
    for i in range(0, len(image) - 8):
        if image[i] != 0x00 or image[i + 1] != 0x1F:
            continue
        stop = min(i + 12, limit)
        for j in range(i + 2, stop):
            if image[j] != 0x65 or image[j + 3] != 0xF4:
                continue
            imm = image[j + 1] | (image[j + 2] << 8)
            if imm in (0x100, 0x120):
                return HOLE_1F00 + imm
    return 0x2020


def _skipped(addr: int, hole: int) -> bool:
    return (
        HOLE_400 <= addr < 0x500
        or HOLE_1B00 <= addr < 0x1C00
        or HOLE_1F00 <= addr < hole
    )


def byte_sum(image: bytes) -> int:
    hole = hole_end(image)
    windows = 12 if len(image) == SIZE_256K else 5
    upper = 0xC000 + windows * 0x4000
    total = 0
    for addr in range(FLASH_BASE, SUMMARY):
        if _skipped(addr, hole):
            continue
        total += image[addr]
    end = min(upper, len(image))
    for addr in range(0xC000, end):
        total += image[addr]
    return total & 0xFFFF


def stored_sum(image: bytes) -> int:
    if len(image) < SUMMARY + 2:
        return -1
    return (image[SUMMARY] << 8) | image[SUMMARY + 1]


def report(image: bytes) -> str:
    lines = [f"length 0x{len(image):X}"]
    if len(image) >= IDENT_END:
        lines.append("ident " + ident(image).strip())
    if len(image) >= SUMMARY + 2:
        got = byte_sum(image)
        stored = stored_sum(image)
        state = "match" if got == stored else "differ"
        lines.append(f"checksum {got:04X} stored {stored:04X} {state}")
        lines.append(f"hole_end 0x{hole_end(image):X}")
    if len(image) > RESET + 1:
        reset = image[RESET] | (image[RESET + 1] << 8)
        lines.append(f"reset_word 0x{reset:04X}")
    if len(image) > CCB:
        lines.append(f"ccb 0x{image[CCB]:02X}")
    return "\n".join(lines) + "\n"
