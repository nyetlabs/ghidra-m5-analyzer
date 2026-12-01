"""Write a label TSV for an M5.9.2 image from its ecu-corpus definition.

Columns match the ME7 importer, plus width (1 byte, 2 little-endian word,
0 ASCII string). The first name at an address is the label; later names at
that address are recorded in the comment. A repeated name at a new address
gets an _ADDR suffix.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from m5tools.layout import CCB, VECTORS

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")


def die(message: str) -> None:
    raise SystemExit(f"m5labels: {message}")


def slug(text: str) -> str:
    parts = re.findall(r"[A-Za-z0-9]+", text)
    if not parts:
        die(f"no name in {text!r}")
    name = "_".join(parts)
    if name[0].isdigit():
        name = "_" + name
    return name


def clean(text: str) -> str:
    return " ".join(text.replace("\t", " ").split())


def units(node: dict) -> str:
    value = node.get("value") or {}
    unit = clean(value.get("units") or "")
    desc = clean(value.get("description") or "")
    if unit and unit != "-":
        return f"{desc} [{unit}]" if desc and desc != "-" else f"[{unit}]"
    return desc


def add(rows: list[dict], addr: int, size: int, width: int, name: str, comment: str) -> None:
    if not NAME.fullmatch(name):
        die(f"bad label {name!r} at {addr:#x}")
    if size < 1:
        die(f"{name} has no size")
    rows.append({
        "addr": addr,
        "size": size,
        "width": width,
        "name": name,
        "comment": clean(comment),
    })


def from_defs(doc: dict) -> list[dict]:
    rows: list[dict] = []
    for obj in doc["objects"]:
        bits = obj["data"]["bits"]
        width = bits // 8
        size = obj["rows"] * obj["cols"] * width
        name = obj["id"] or slug(obj.get("description") or "")
        comment = clean(obj.get("description") or "")
        unit = units(obj)
        if unit and unit not in comment:
            comment = f"{comment} {unit}".strip()
        add(rows, int(obj["address"], 16), size, width, name, comment)
        for axis, dim in (("x", obj["cols"]), ("y", obj["rows"])):
            ax = obj.get(axis)
            if not ax or "address" not in ax:
                continue
            aw = ax["data"]["bits"] // 8
            add(rows, int(ax["address"], 16), dim * aw, aw, f"{name}_{axis.upper()}",
                f"{axis.upper()} axis of {name}. {units(ax)}")
    return rows


def ident_span(image: bytes) -> tuple[int, int]:
    start = image.find(b"8D0907558")
    if start < 0:
        start = image.find(b"M5.9")
    if start < 0:
        die("ident string not in image")
    end = start
    while end < len(image) and 32 <= image[end] < 127:
        end += 1
    return start, end - start


def merge(rows: list[dict]) -> list[dict]:
    """One row per address. Clip each size so it stops at the next label."""
    by_addr: dict[int, dict] = {}
    order: list[int] = []
    for row in rows:
        cur = by_addr.get(row["addr"])
        if cur is None:
            by_addr[row["addr"]] = dict(row)
            order.append(row["addr"])
            continue
        extra = row["name"]
        if extra != cur["name"] and extra not in cur["comment"]:
            cur["comment"] = f"{cur['comment']} also {extra}".strip()
        if row["size"] < cur["size"]:
            cur["size"] = row["size"]
            cur["width"] = row["width"]
    used: set[str] = set()
    merged = [by_addr[addr] for addr in order]
    merged.sort(key=lambda row: row["addr"])
    for i, row in enumerate(merged):
        name = row["name"]
        if name in used:
            name = f"{name}_{row['addr']:04X}"
            row["name"] = name
        used.add(name)
        if i + 1 < len(merged):
            gap = merged[i + 1]["addr"] - row["addr"]
            if row["size"] > gap:
                row["size"] = gap
        if row["width"] > 1 and row["size"] % row["width"]:
            row["width"] = 1
    return merged


def write_tsv(path: Path, rows: list[dict]) -> None:
    lines = ["addr\tname\tsize\twidth\tcomment"]
    for row in rows:
        lines.append(
            f"{row['addr']:04X}\t{row['name']}\t{row['size']}\t{row['width']}\t{row['comment']}"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_rows(doc: dict, image: bytes) -> list[dict]:
    rows = from_defs(doc)
    for addr, name, _handler in VECTORS:
        add(rows, addr, 2, 2, name, "80C196 vector")
    add(rows, CCB, 1, 1, "CCB", "80C196 chip configuration byte")
    start, length = ident_span(image)
    add(rows, start, length, 0, "IDENT", image[start:start + length].decode("ascii"))
    return merge(rows)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("defs", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args(argv)
    doc = json.loads(args.defs.read_text(encoding="utf-8"))
    image = args.image.read_bytes()
    merged = build_rows(doc, image)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    write_tsv(args.out, merged)
    print(f"labels {len(merged)} -> {args.out}")


if __name__ == "__main__":
    main()
