#!/usr/bin/env python3
"""Standalone hourly cleanup CLI for Notify Hub (wraps media.py --cleanup)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import media  # noqa: E402


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    if "--cleanup" not in args:
        args = ["--cleanup"] + args
    return media.main(args)


if __name__ == "__main__":
    raise SystemExit(main())
