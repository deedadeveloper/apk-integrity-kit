#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import datetime
import json
import sys
import subprocess
from pathlib import Path

import jsonschema

from suro_utils import atomic_write_json, calculate_suro_sha256, run_suro


def get_installed_apks():
    """Query package manager through suro; ordinary Termux access is not assumed."""
    try:
        result = run_suro(["pm", "list", "packages", "-f"], text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[!] Cannot query installed APK paths: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    apks = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            content = line[8:]
            if "=" in content:
                path_str, package = content.rsplit("=", 1)
                apks.append((path_str, package))
    return apks


def process_target(path_str, package=None):
    record = {
        "package": package,
        "path": str(path_str),
        "status": "success",
        "sha256": None,
        "error": None,
    }
    if package:
        print(f"Package: {package}")
    print(f"Path:    {path_str}")
    try:
        # Do not use Path.is_file(): it checks Termux's permissions, not suro's.
        digest = calculate_suro_sha256(path_str)
        record["sha256"] = digest
        print(f"SHA-256: {digest}")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        record["status"] = "inaccessible"
        record["error"] = str(exc)
        print(f"[!] Privileged hash failed: {exc}")
    print("-" * 60)
    return record


def validate_output(data):
    """Fail closed if the schema is missing, malformed, or the result is invalid."""
    schema_path = Path(__file__).resolve().with_name("audit_schema.json")
    try:
        with schema_path.open("r", encoding="utf-8") as stream:
            schema = json.load(stream)
        jsonschema.validate(instance=data, schema=schema)
    except (OSError, json.JSONDecodeError, jsonschema.SchemaError, jsonschema.ValidationError) as exc:
        print(f"[!] Audit output validation failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print("[+] Schema validation passed.")


def main():
    parser = argparse.ArgumentParser(description="APK Integrity Auditor & Exporter")
    parser.add_argument("path", nargs="?", help="Optional specific file path to check")
    parser.add_argument("-o", "--output", help="Export results to a JSON file")
    args = parser.parse_args()
    results = {
        "timestamp": datetime.datetime.now().isoformat(),
        "scan_type": "single" if args.path else "full_device",
        "items": [],
    }
    if args.path:
        results["items"].append(process_target(args.path))
    else:
        print("Fetching installed APK paths through suro...")
        apks = get_installed_apks()
        print(f"Found {len(apks)} package paths.")
        results["items"] = [process_target(path, package) for path, package in apks]

    validate_output(results)
    if args.output:
        try:
            atomic_write_json(args.output, results, indent=2)
            print(f"[+] Results atomically exported to {Path(args.output).resolve()}")
        except OSError as exc:
            print(f"[!] Failed to export JSON: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
