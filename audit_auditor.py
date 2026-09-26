#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import datetime
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import jsonschema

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

def get_installed_apks():
    """Locates suro.sh dynamically and queries package manager."""
    suro_path = None

    candidates = [
        Path("./suro.sh"),
        Path.home() / "suro.sh",
        Path.home() / "bin" / "suro.sh",
        Path.home() / "Gem" / "bin" / "suro.sh",
        Path.home() / ".local" / "bin" / "suro.sh"
    ]
    for candidate in candidates:
        if candidate.exists():
            suro_path = candidate.resolve()
            break

    if not suro_path:
        for p in Path.home().rglob("suro.sh"):
            if p.is_file():
                suro_path = p.resolve()
                break

    if not suro_path or not suro_path.exists():
        print("Error: Could not locate suro.sh anywhere in your home directory.", file=sys.stderr)
        sys.exit(1)

    try:
        result = subprocess.run(
            [str(suro_path), "pm", "list", "packages", "-f"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
    except subprocess.CalledProcessError as e:
        print(f"Error executing package manager via wrapper: {e.stderr.strip()}", file=sys.stderr)
        sys.exit(1)

    apks = []
    for line in result.stdout.splitlines():
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path_str, pkg_name = content.rsplit("=", 1)
                apks.append((path_str, pkg_name))
    return apks

def process_target(path_str, pkg_name=None):
    path = Path(path_str)
    record = {
        "package": pkg_name,
        "path": str(path),
        "status": "success",
        "sha256": None,
        "error": None
    }

    if pkg_name:
        print(f"Package: {pkg_name}")
    print(f"Path:    {path}")

    if path.is_file():
        try:
            hashes = calculate_hashes(path)
            record["sha256"] = hashes["sha256"]
            print(f"SHA-256: {hashes['sha256']}")
        except Exception as e:
            record["status"] = "error"
            record["error"] = str(e)
            print(f"Error reading file: {e}")
    else:
        record["status"] = "inaccessible"
        record["error"] = "File not accessible or restricted"
        print("[!] Status: File not accessible or restricted.")

    print("-" * 60)
    return record

def validate_output(data):
    """Validates output dictionary against audit_schema.json using jsonschema."""
    schema_path = Path("audit_schema.json")
    if not schema_path.exists():
        print("[!] Warning: audit_schema.json not found. Skipping schema validation.", file=sys.stderr)
        return

    try:
        with open(schema_path, "r", encoding="utf-8") as f:
            schema = json.load(f)
        jsonschema.validate(instance=data, schema=schema)
        print("[+] Schema validation passed successfully.")
    except jsonschema.ValidationError as e:
        print(f"[!] Schema Validation Error: {e.message}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[!] Failed to parse schema file: {e}", file=sys.stderr)
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description="APK Integrity Auditor & Exporter")
    parser.add_argument("path", nargs="?", help="Optional specific APK file path to check")
    parser.add_argument("-o", "--output", help="Export results to a JSON file", default=None)
    args = parser.parse_args()

    results = {
        "timestamp": datetime.datetime.now().isoformat(),
        "scan_type": "single" if args.path else "full_device",
        "items": []
    }

    if args.path:
        print(f"Auditing single target: {args.path}\n")
        results["items"].append(process_target(args.path))
    else:
        print("Fetching installed APK paths from device...")
        apks = get_installed_apks()
        print(f"Found {len(apks)} packages. Beginning hash verification...\n")

        for path_str, pkg_name in apks:
            results["items"].append(process_target(path_str, pkg_name))

    # Enforce formal schema validation before export
    validate_output(results)

    if args.output:
        output_path = Path(args.output)
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=4)
            print(f"[+] Results successfully exported to {output_path.resolve()}")
        except Exception as e:
            print(f"[!] Failed to export JSON: {e}", file=sys.stderr)

if __name__ == "__main__":
    main()
