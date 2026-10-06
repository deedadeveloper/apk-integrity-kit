#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import hashlib
import json
import sys
import time

from suro_utils import run_suro


def get_installed_apks():
    """Queries package manager through the canonical suro wrapper."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except Exception as e:
        print(f"[!] Failed to query installed packages via suro: {e}", file=sys.stderr)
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


def calculate_hashes(path_list):
    """Hashes one or more APK components, combining split hashes deterministically."""
    individual_hashes = []

    for p in sorted(path_list):
        try:
            result = run_suro(["cat", str(p)], timeout=10)
        except Exception as e:
            raise IOError(f"suro failed on {p}: {e}") from e
        individual_hashes.append(hashlib.sha256(result.stdout).hexdigest())

    if len(individual_hashes) == 1:
        return individual_hashes[0]

    combined = "".join(individual_hashes).encode("utf-8")
    return hashlib.sha256(combined).hexdigest()


def main():
    print("Querying installed device packages...")
    installed = get_installed_apks()

    manifest = {
        "metadata": {
            "generated_at": int(time.time()),
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_packages": len(installed),
        },
        "items": {},
    }

    total = len(installed)
    print(f"Processing {total} packages...")

    for i, (pkg, paths) in enumerate(installed.items(), 1):
        print(f"[{i}/{total}] Hashing {pkg}...", end="\r", flush=True)
        try:
            manifest["items"][pkg] = calculate_hashes(paths)
        except Exception as e:
            print(f"\n[!] Skipping {pkg}: {e}", file=sys.stderr)

    print("\nSaving manifest...")
    with open("baseline_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"Done! Baseline generated with {len(manifest['items'])} packages.")


if __name__ == "__main__":
    main()
