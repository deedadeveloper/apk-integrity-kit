#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import datetime
import json
import sys
import urllib.request
from pathlib import Path

def fetch_fdroid_baseline(index_url):
    """Parses an F-Droid index.json to extract package hashes."""
    print(f"Fetching F-Droid index from: {index_url}")
    baseline_items = {}
    try:
        req = urllib.request.Request(
            index_url,
            headers={"User-Agent": "APK-Auditor-Tool/1.0"}
        )
        with urllib.request.urlopen(req) as response:
            data = json.loads(response.read().decode("utf-8"))
            packages = data.get("packages", {})
            for pkg_name, versions in packages.items():
                if not versions:
                    continue
                latest_version = versions[0]
                binaries = latest_version.get("binaries", [])
                if binaries:
                    sha256 = binaries[0].get("hash")
                    if sha256:
                        baseline_items[pkg_name] = {
                            "sha256": sha256,
                            "source": "fdroid",
                            "version": latest_version.get("versionName")
                        }
        print(f"[+] Successfully extracted {len(baseline_items)} entries from F-Droid index.")
    except Exception as e:
        print(f"[!] Error fetching F-Droid index: {e}", file=sys.stderr)
    return baseline_items

def fetch_github_release_baseline(repo_slug):
    """Queries GitHub Releases API for asset hashes or metadata."""
    print(f"Fetching GitHub release metadata for: {repo_slug}")
    baseline_items = {}
    api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"
    try:
        req = urllib.request.Request(
            api_url,
            headers={
                "User-Agent": "APK-Auditor-Tool/1.0",
                "Accept": "application/vnd.github+json"
            }
        )
        with urllib.request.urlopen(req) as response:
            release_data = json.loads(response.read().decode("utf-8"))
            tag_name = release_data.get("tag_name", "unknown")
            for asset in release_data.get("assets", []):
                name = asset.get("name", "")
                if name.endswith(".apk"):
                    download_url = asset.get("browser_download_url")
                    baseline_items[name] = {
                        "tag": tag_name,
                        "download_url": download_url,
                        "source": "github"
                    }
        print(f"[+] Successfully extracted release assets for {repo_slug}.")
    except Exception as e:
        print(f"[!] Error fetching GitHub release data: {e}", file=sys.stderr)
    return baseline_items

def main():
    parser = argparse.ArgumentParser(description="Ingest Upstream Baselines for APK Auditor")
    parser.add_argument("-f", "--fdroid", help="URL to F-Droid index.json", default=None)
    parser.add_argument("-g", "--github", help="GitHub repository slug (e.g., 'owner/repo')", default=None)
    parser.add_argument("-o", "--output", required=True, help="Output JSON manifest file path")
    args = parser.parse_args()

    combined_baseline = {
        "timestamp": datetime.datetime.now().isoformat(),
        "items": {}
    }

    if args.fdroid:
        fdroid_items = fetch_fdroid_baseline(args.fdroid)
        combined_baseline["items"].update(fdroid_items)

    if args.github:
        github_items = fetch_github_release_baseline(args.github)
        combined_baseline["items"].update(github_items)

    if not args.fdroid and not args.github:
        print("[!] Error: You must specify at least one source (--fdroid or --github).", file=sys.stderr)
        sys.exit(1)

    output_path = Path(args.output)
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(combined_baseline, f, indent=4)
        print(f"[+] Baseline manifest successfully saved to {output_path.resolve()}")
    except Exception as e:
        print(f"[!] Failed to write baseline file: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
