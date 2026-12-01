#!/usr/bin/env python3
"""Compatibility wrapper. The implementation lives in tools/m5tools."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools" / "m5tools"))

from m5tools.headless import main  # noqa: E402

if __name__ == "__main__":
    main()
