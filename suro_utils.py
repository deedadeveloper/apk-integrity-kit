#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Sequence

SURO_PATH = Path("/data/data/com.termux/files/usr/bin/suro")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def run_suro(
    args: Sequence[str],
    *,
    text: bool = False,
    timeout: int | float | None = 30,
) -> subprocess.CompletedProcess:
    """Run the canonical Termux suro wrapper with captured output and a timeout."""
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


def calculate_suro_sha256(path: str | Path, *, timeout: int | float = 60) -> str:
    """Hash a device file through suro without copying its bytes into Python memory."""
    target = str(path)
    result = run_suro(["sha256sum", target], text=True, timeout=timeout)
    fields = result.stdout.strip().split(maxsplit=1)
    if not fields or not SHA256_RE.fullmatch(fields[0]):
        detail = result.stdout.strip() or result.stderr.strip() or "empty sha256sum output"
        raise ValueError(f"Unexpected sha256sum output for {target!r}: {detail}")
    return fields[0].lower()


def atomic_write_json(path: str | Path, data: object, *, indent: int = 2) -> None:
    """Write JSON to a temporary file in the destination directory, then replace atomically."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=indent, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, target)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
