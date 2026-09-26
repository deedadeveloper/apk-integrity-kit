#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import sys
from pathlib import Path

def calculate_hashes(file_path):
    """Calculates SHA-256 hash for a given file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(65536), b""):
                sha256_hash.update(byte_block)
        return {"sha256": sha256_hash.hexdigest()}
    except Exception as e:
        raise IOError(f"Failed to read file: {e}")

def main():
    parser = argparse.ArgumentParser(description="Standalone APK/File Hash Checker")
    parser.add_argument("path", help="Path to the file to hash")
    args = parser.parse_args()

    path = Path(args.path)
    if not path.is_file():
        print(f"[!] Error: File not found or inaccessible: {path}", file=sys.stderr)
        sys.exit(1)

    print(f"Target: {path}")
    try:
        hashes = calculate_hashes(path)
        print(f"SHA-256: {hashes['sha256']}")
    except Exception as e:
        print(f"[!] Error reading file: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
