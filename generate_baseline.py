#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

from suro_utils import atomic_write_json, calculate_suro_sha256, run_suro


def get_installed_apks():
    """Return package names mapped to their installed APK component paths."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[!] Failed to query installed packages via suro: {exc}", file=sys.stderr)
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


def calculate_hashes(path_list):
    """Hash APK components; split packages use a documented deterministic composite digest."""
    individual_hashes = [calculate_suro_sha256(path) for path in sorted(path_list)]
    if len(individual_hashes) == 1:
        return individual_hashes[0]
    # Composite digest: SHA-256 of sorted component SHA-256 hex strings, not APK bytes.
    return hashlib.sha256("".join(individual_hashes).encode("ascii")).hexdigest()


def main():
    print("Querying installed device packages...")
    installed = get_installed_apks()
    items, failures = {}, {}
    total = len(installed)
    print(f"Processing {total} packages...")

    for index, (package, paths) in enumerate(sorted(installed.items()), 1):
        print(f"[{index}/{total}] Hashing {package}...", flush=True)
        try:
            items[package] = {
                "sha256": calculate_hashes(paths),
                "components": len(paths),
                "hash_method": "sha256" if len(paths) == 1 else "sha256-of-sorted-component-sha256-hex",
            }
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            failures[package] = str(exc)
            print(f"[!] Failed {package}: {exc}", file=sys.stderr)

    # Never silently turn failed reads into a baseline that looks complete.
    if failures:
        print(
            f"[!] Refusing to write a complete baseline: {len(failures)} of {total} "
            "packages could not be hashed. Existing output is left untouched.",
            file=sys.stderr,
        )
        print(json.dumps({"failed_packages": failures}, indent=2), file=sys.stderr)
        raise SystemExit(2)

    manifest = {
        "schema_version": 1,
        "metadata": {
            "generated_at": int(time.time()),
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_packages": total,
            "complete": True,
        },
        "items": items,
    }
    output = Path("baseline_manifest.json")
    try:
        atomic_write_json(output, manifest)
    except OSError as exc:
        print(f"[!] Failed to save baseline: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print(f"[+] Complete baseline saved: {len(items)} packages -> {output.resolve()}")


if __name__ == "__main__":
    main()
