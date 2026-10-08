#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
import sys

from suro_utils import calculate_suro_sha256, run_suro


def get_installed_apks():
    """Query installed APK paths using the configured privileged wrapper."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[!] Cannot query installed APK paths: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    apks = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path, package = content.rsplit("=", 1)
                apks.append((path, package))
    return apks


def main():
    apks = get_installed_apks()
    print(f"Found {len(apks)} package paths. Hashing through suro...\n")
    for path, package in apks:
        print(f"Package: {package}")
        print(f"Path:    {path}")
        try:
            print(f"SHA-256: {calculate_suro_sha256(path)}")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"[!] Status: inaccessible or hashing failed: {exc}")
        print("-" * 60)


if __name__ == "__main__":
    main()
