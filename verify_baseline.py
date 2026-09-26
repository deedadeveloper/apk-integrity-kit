#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

def calculate_hashes(path_list):
    """Calculates SHA-256 hashes for one or more APK paths, combining splits deterministically."""
    if isinstance(path_list, (str, Path)):
        path_list = [path_list]
    
    individual_hashes = []
    # Sort paths to ensure consistent combination order regardless of pm output order
    for p in sorted(path_list):
        try:
            result = subprocess.run(
                ["suro", "cat", str(p)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True
            )
            file_hash = hashlib.sha256(result.stdout).hexdigest()
            individual_hashes.append(file_hash)
        except subprocess.CalledProcessError as e:
            err_output = e.stderr.decode("utf-8", errors="ignore").strip()
            raise IOError(f"suro failed on {p} (status {e.returncode}): {err_output}")
    
    if len(individual_hashes) == 1:
        return individual_hashes[0]
    else:
        # If there are split APKs, combine their hashes into a single master hash
        combined = "".join(individual_hashes).encode("utf-8")
        return hashlib.sha256(combined).hexdigest()

def get_installed_apks():
    """Queries package manager for installed APK paths, grouping split APKs into lists."""
    try:
        result = subprocess.run(
            ["suro", "pm", "list", "packages", "-f"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
    except subprocess.CalledProcessError as e:
        print(f"Error executing package manager via suro: {e.stderr}", file=sys.stderr)
        sys.exit(1)

    apks = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path_str, pkg_name = content.rsplit("=", 1)
                if pkg_name not in apks:
                    apks[pkg_name] = []
                apks[pkg_name].append(path_str)
            elif content.endswith(".apex"):
                pkg_name = content.split("/")[-1].replace(".apex", "")
                if pkg_name not in apks:
                    apks[pkg_name] = []
                apks[pkg_name].append(content)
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

    print(f"Loaded baseline with {len(baseline_items)} entries. Querying device packages via Shizuku...")
    installed_apks = get_installed_apks()
    print(f"Successfully parsed {len(installed_apks)} unique packages from device.\n")

    mismatches = []
    missing = []
    new_packages = []
    verified_count = 0

    for pkg_name, path_list in installed_apks.items():
        if pkg_name in baseline_items:
            expected_hash = baseline_items[pkg_name]
            if isinstance(expected_hash, dict):
                expected_hash = expected_hash.get("sha256")

            try:
                current_hash = calculate_hashes(path_list)
                if current_hash == expected_hash:
                    verified_count += 1
                else:
                    mismatches.append({"package": pkg_name, "expected": expected_hash, "actual": current_hash})
            except Exception as e:
                print(f"[!] Warning: Could not read components for {pkg_name}: {e}", file=sys.stderr)
                missing.append(pkg_name)
        else:
            new_packages.append(pkg_name)

    print("=== Verification Summary ===")
    print(f"Verified Matching: {verified_count}")
    print(f"Tampered/Mismatched: {len(mismatches)}")
    print(f"New/Unregistered: {len(new_packages)}")
    print(f"Missing from Device: {len(missing)}")
    print("-" * 40)

    if mismatches:
        print("[!] CRITICAL: Hash mismatches detected:")
        for item in mismatches:
            print(f"  - {item['package']}")
            print(f"    Expected: {item['expected']}")
            print(f"    Actual:   {item['actual']}")
        sys.exit(2)
    else:
        sys.exit(0)

if __name__ == "__main__":
    main()
