#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
import sys
from pathlib import Path
from hashcheck import calculate_hashes

def get_installed_apks():
    """Queries package manager for installed APK paths and package names."""
    try:
        result = subprocess.run(
            ["pm", "list", "packages", "-f"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
    except subprocess.CalledProcessError as e:
        print(f"Error executing package manager: {e.stderr}", file=sys.stderr)
        sys.exit(1)

    apks = []
    for line in result.stdout.splitlines():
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
