#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
import hashlib
import json
import sys
import time
from pathlib import Path

def get_installed_apks():
    result = subprocess.run(
        ["suro", "pm", "list", "packages", "-f"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True
    )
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
    individual_hashes = []
    for p in sorted(path_list):
        result = subprocess.run(
            ["suro", "cat", str(p)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=10
        )
        individual_hashes.append(hashlib.sha256(result.stdout).hexdigest())
    
    if len(individual_hashes) == 1:
        return individual_hashes[0]
    else:
        combined = "".join(individual_hashes).encode("utf-8")
        return hashlib.sha256(combined).hexdigest()

def main():
    print("Querying installed device packages...")
    installed = get_installed_apks()
    
    manifest = {
        "metadata": {
            "generated_at": int(time.time()),
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_packages": len(installed)
        },
        "items": {}
    }
    
    total = len(installed)
    print(f"Processing {total} packages...")
    
    for i, (pkg, paths) in enumerate(installed.items(), 1):
        print(f"[{i}/{total}] Hashing {pkg}...", end="\r", flush=True)
        try:
            manifest["items"][pkg] = calculate_hashes(paths)
        except Exception as e:
            print(f"\n[!] Skipping {pkg}: {e}")
            
    print("\nSaving manifest...")
    with open("baseline_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        
    print(f"Done! Baseline generated with {len(manifest['items'])} packages.")

if __name__ == "__main__":
    main()
