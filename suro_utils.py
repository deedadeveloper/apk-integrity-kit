#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
from pathlib import Path
from typing import Sequence

SURO_PATH = Path("/data/data/com.termux/files/usr/bin/suro")


def run_suro(
    args: Sequence[str],
    *,
    text: bool = False,
    timeout: int | float | None = None,
) -> subprocess.CompletedProcess:
    """Run the canonical Termux suro wrapper with captured output."""
    if not SURO_PATH.is_file():
        raise FileNotFoundError(f"suro not found at {SURO_PATH}")
    if not SURO_PATH.stat().st_mode & 0o111:
        raise PermissionError(f"suro is not executable: {SURO_PATH}")

    return subprocess.run(
        [str(SURO_PATH), *map(str, args)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=True,
        timeout=timeout,
    )
