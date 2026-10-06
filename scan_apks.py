#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
from pathlib import Path

from hashchecker import calculate_hashes
from suro_utils import run_suro


def get_installed_apks():
    """Queries package manager for installed APK paths and package names."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except Exception as e:
        print(f"Error executing package manager via suro: {e}", file=sys.stderr)
        sys.exit(1)

    apks = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path_str, pkg_name = content.rsplit("=", 1)
                apks.append((path_str, pkg_name))
    return apks


def main():
    print("Fetching installed APK paths from device...")
    apks = get_installed_apks()
    print(f"Found {len(apks)} packages. Beginning hash verification...\n")

    for path_str, pkg_name in apks:
        path = Path(path_str)
        print(f"Package: {pkg_name}")
        print(f"Path:    {path}")
        if path.is_file():
            try:
                hashes = calculate_hashes(path)
                print(f"SHA-256: {hashes['sha256']}")
            except Exception as e:
                print(f"Error reading file: {e}")
        else:
            print("[!] Status: File not accessible or restricted.")
        print("-" * 60)


if __name__ == "__main__":
    main()
