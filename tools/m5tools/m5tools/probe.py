"""Print the M5.9.2 ident, checksum, and vector word at 0x2080."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from m5tools.layout import report


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args(argv)
    if not args.image.is_file():
        raise SystemExit(f"m5probe: missing {args.image}")
    sys.stdout.write(report(args.image.read_bytes()))


if __name__ == "__main__":
    main()
