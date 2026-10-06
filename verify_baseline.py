#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import json
import sys
from pathlib import Path

from suro_utils import run_suro


def calculate_hashes(path_list):
    """Calculates SHA-256 hashes for one or more APK paths, combining splits deterministically."""
    if isinstance(path_list, (str, Path)):
        path_list = [path_list]

    individual_hashes = []
    for p in sorted(path_list):
        try:
            result = run_suro(["cat", str(p)])
        except Exception as e:
            raise IOError(f"suro failed on {p}: {e}") from e
        individual_hashes.append(hashlib.sha256(result.stdout).hexdigest())

    if len(individual_hashes) == 1:
        return individual_hashes[0]

    combined = "".join(individual_hashes).encode("utf-8")
    return hashlib.sha256(combined).hexdigest()


def get_installed_apks():
    """Queries package manager through suro, grouping split APKs into lists."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except Exception as e:
        print(f"Error executing package manager via suro: {e}", file=sys.stderr)
        sys.exit(1)

    apks = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path_str, pkg_name = content.rsplit("=", 1)
                apks.setdefault(pkg_name, []).append(path_str)
            elif content.endswith(".apex"):
                pkg_name = content.split("/")[-1].replace(".apex", "")
                apks.setdefault(pkg_name, []).append(content)
    return apks


def load_baseline(baseline_path):
    """Loads the JSON baseline manifest."""
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] Error loading baseline file '{baseline_path}': {e}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Verify APK Integrity Against a Baseline Manifest")
    parser.add_argument("-b", "--baseline", required=True, help="Path to the baseline JSON manifest file")
    args = parser.parse_args()

    baseline_data = load_baseline(args.baseline)
    baseline_items = baseline_data.get("items", baseline_data)

    print(f"Loaded baseline with {len(baseline_items)} entries. Querying device packages via suro...")
    installed_apks = get_installed_apks()
    print(f"Successfully parsed {len(installed_apks)} unique packages from device.\n")

    mismatches = []
    unreadable = []
    new_packages = []
    verified_count = 0

    for pkg_name, path_list in installed_apks.items():
        if pkg_name not in baseline_items:
            new_packages.append(pkg_name)
            continue

        expected_hash = baseline_items[pkg_name]
        if isinstance(expected_hash, dict):
            expected_hash = expected_hash.get("sha256")

        try:
            current_hash = calculate_hashes(path_list)
        except Exception as e:
            print(f"[!] Warning: Could not read components for {pkg_name}: {e}", file=sys.stderr)
            unreadable.append(pkg_name)
            continue

        if current_hash == expected_hash:
            verified_count += 1
        else:
            mismatches.append({
                "package": pkg_name,
                "expected": expected_hash,
                "actual": current_hash,
            })

    installed_names = set(installed_apks)
    missing_packages = sorted(set(baseline_items) - installed_names)

    print("=== Verification Summary ===")
    print(f"Verified Matching: {verified_count}")
    print(f"Tampered/Mismatched: {len(mismatches)}")
    print(f"New/Unregistered: {len(new_packages)}")
    print(f"Unreadable: {len(unreadable)}")
    print(f"Missing from Device: {len(missing_packages)}")
    print("-" * 40)

    if mismatches:
        print("[!] CRITICAL: Hash mismatches detected:")
        for item in mismatches:
            print(f"  - {item['package']}")
            print(f"    Expected: {item['expected']}")
            print(f"    Actual:   {item['actual']}")

    if missing_packages:
        print("[!] Baseline packages missing from device:")
        for pkg_name in missing_packages:
            print(f"  - {pkg_name}")

    if new_packages:
        print("[!] Packages present on device but absent from baseline:")
        for pkg_name in new_packages:
            print(f"  - {pkg_name}")

    if mismatches or missing_packages or new_packages or unreadable:
        sys.exit(2)

    sys.exit(0)


if __name__ == "__main__":
    main()
