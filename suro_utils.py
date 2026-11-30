#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import subprocess
from pathlib import Path
from typing import Sequence

# Termux/Android default location for the suro execution backend.
# Override it on other systems (or a non-default Termux install) with
# the SURO_PATH environment variable, e.g. SURO_PATH=/usr/local/bin/suro.
DEFAULT_SURO_PATH = Path("/data/data/com.termux/files/usr/bin/suro")
SURO_PATH = Path(os.environ.get("SURO_PATH", DEFAULT_SURO_PATH))


def is_suro_available() -> bool:
    """Return True when the suro executable exists and is executable.

    Importing this module never touches the filesystem, so file-only
    tools can import it on desktop Linux where suro is absent.
    """
    return SURO_PATH.is_file() and bool(SURO_PATH.stat().st_mode & 0o111)


def run_suro(
    args: Sequence[str],
    *,
    text: bool = False,
    timeout: int | float | None = None,
) -> subprocess.CompletedProcess:
    """Run the canonical Termux suro wrapper with captured output.

    suro is optional: a clear error is raised only when it is actually
    needed, so file-only tools keep working on desktop Linux.
    """
    if not SURO_PATH.is_file():
        raise FileNotFoundError(
            f"suro not found at {SURO_PATH}. suro is the Termux/Android "
            "execution backend; install it on Termux/Android or set "
            "the SURO_PATH environment variable to its location."
        )
    if not SURO_PATH.stat().st_mode & 0o111:
        raise PermissionError(
            f"suro is not executable: {SURO_PATH}. Set the SURO_PATH "
            "environment variable to an executable suro binary."
        )

    return subprocess.run(
        [str(SURO_PATH), *map(str, args)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=True,
        timeout=timeout,
    )
