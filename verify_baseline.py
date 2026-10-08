#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from suro_utils import calculate_suro_sha256, run_suro

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def calculate_hashes(path_list):
    """Hash APK components through suro without buffering entire APKs in Python."""
    if isinstance(path_list, (str, Path)):
        path_list = [path_list]
    individual_hashes = [calculate_suro_sha256(path) for path in sorted(path_list)]
    if len(individual_hashes) == 1:
        return individual_hashes[0]
    # Composite digest: SHA-256 of sorted component SHA-256 hex strings, not APK bytes.
    return hashlib.sha256("".join(individual_hashes).encode("ascii")).hexdigest()


def get_installed_apks():
    """Query package manager through suro and group split APKs by package name."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[!] Cannot query installed packages through suro: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    apks = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path_str, pkg_name = content.rsplit("=", 1)
                apks.setdefault(pkg_name, []).append(path_str)
    return apks


def load_baseline(baseline_path):
    """Load a device-package manifest and reject malformed or artifact-only entries."""
    try:
        with open(baseline_path, "r", encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[!] Cannot load baseline {baseline_path}: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    if not isinstance(data, dict) or not isinstance(data.get("items"), dict):
        raise SystemExit("[!] Invalid baseline: expected an object with an 'items' object.")
    metadata = data.get("metadata", {})
    if isinstance(metadata, dict) and metadata.get("complete") is False:
        raise SystemExit("[!] Refusing to verify against a baseline marked incomplete.")

    normalized = {}
    for package, entry in data["items"].items():
        if not isinstance(package, str) or not package:
            raise SystemExit("[!] Invalid baseline: package keys must be non-empty strings.")
        digest = entry.get("sha256") if isinstance(entry, dict) else entry
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest.lower()):
            raise SystemExit(
                f"[!] Invalid baseline entry for {package!r}: expected a 64-character SHA-256 digest."
            )
        normalized[package] = digest.lower()
    if not normalized:
        raise SystemExit("[!] Invalid baseline: no usable package hashes found.")
    return normalized


def main():
    parser = argparse.ArgumentParser(description="Verify installed APK integrity against a baseline")
    parser.add_argument("-b", "--baseline", required=True, help="Device package baseline JSON")
    args = parser.parse_args()

    baseline_items = load_baseline(args.baseline)
    print(f"Loaded {len(baseline_items)} validated baseline entries. Querying device...")
    installed_apks = get_installed_apks()
    mismatches, unreadable, new_packages = [], [], []
    verified_count = 0

    for package, paths in sorted(installed_apks.items()):
        if package not in baseline_items:
            new_packages.append(package)
            continue
        try:
            current_hash = calculate_hashes(paths)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"[!] Could not hash {package}: {exc}", file=sys.stderr)
            unreadable.append(package)
            continue
        expected_hash = baseline_items[package]
        if current_hash == expected_hash:
            verified_count += 1
        else:
            mismatches.append({"package": package, "expected": expected_hash, "actual": current_hash})

    missing = sorted(set(baseline_items) - set(installed_apks))
    print("\n=== Verification Summary ===")
    print(f"Verified matching: {verified_count}")
    print(f"Hash mismatches: {len(mismatches)}")
    print(f"New/unregistered packages: {len(new_packages)}")
    print(f"Unreadable packages: {len(unreadable)}")
    print(f"Baseline packages missing from device: {len(missing)}")
    for item in mismatches:
        print(f"[!] MISMATCH {item['package']} expected={item['expected']} actual={item['actual']}")
    for package in missing:
        print(f"[!] MISSING {package}")
    for package in new_packages:
        print(f"[!] NEW {package}")
    if mismatches or missing or new_packages or unreadable:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
