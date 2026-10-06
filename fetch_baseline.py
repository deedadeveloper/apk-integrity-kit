#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

F_DROID_SIGNING_FINGERPRINT = "802A9799016112346E1FEFF47A029E54DD5DCE7A"
F_DROID_KEY_URL = (
    "https://keys.openpgp.org/vks/v1/by-fingerprint/"
    f"{F_DROID_SIGNING_FINGERPRINT}"
)


def download_bytes(url):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "APK-Auditor-Tool/1.0"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def verify_gpg_signature(data, signature, fingerprint):
    """Verify detached GPG signature using an isolated temporary keyring."""
    if shutil.which("gpg") is None:
        raise RuntimeError("gpg is required for signed F-Droid baseline ingestion")

    normalized = fingerprint.replace(" ", "").upper()
    with tempfile.TemporaryDirectory(prefix="apk-auditor-gpg-") as gnupg_home:
        os.chmod(gnupg_home, 0o700)

        key_data = download_bytes(
            F_DROID_KEY_URL
            if normalized == F_DROID_SIGNING_FINGERPRINT
            else (
                "https://keys.openpgp.org/vks/v1/by-fingerprint/"
                f"{urllib.parse.quote(normalized)}"
            )
        )

        import_result = subprocess.run(
            ["gpg", "--homedir", gnupg_home, "--batch", "--import"],
            input=key_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        print(import_result.stderr.decode("utf-8", errors="replace").strip())

        fingerprint_result = subprocess.run(
            [
                "gpg",
                "--homedir",
                gnupg_home,
                "--batch",
                "--with-colons",
                "--fingerprint",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        imported_fingerprints = {
            line.split(":")[9].upper()
            for line in fingerprint_result.stdout.splitlines()
            if line.startswith("fpr:") and len(line.split(":")) > 9
        }
        if normalized not in imported_fingerprints:
            raise RuntimeError(
                "Imported GPG key fingerprint does not match the expected fingerprint"
            )

        with tempfile.TemporaryDirectory(prefix="apk-auditor-fdroid-") as work_dir:
            work = Path(work_dir)
            index_path = work / "index.json"
            signature_path = work / "index.json.asc"
            index_path.write_bytes(data)
            signature_path.write_bytes(signature)

            verify_result = subprocess.run(
                [
                    "gpg",
                    "--homedir",
                    gnupg_home,
                    "--batch",
                    "--status-fd",
                    "1",
                    "--verify",
                    str(signature_path),
                    str(index_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if verify_result.returncode != 0:
                detail = verify_result.stderr.strip()
                raise RuntimeError(f"GPG signature verification failed: {detail}")

            valid_signers = {
                line.split()[2].upper()
                for line in verify_result.stdout.splitlines()
                if line.startswith("[GNUPG:] VALIDSIG ") and len(line.split()) > 2
            }
            if normalized not in valid_signers:
                raise RuntimeError(
                    "GPG signature is valid, but the signing-key fingerprint does not match"
                )

    print(f"[+] GPG signature verified against {normalized}")


def fetch_fdroid_baseline(index_url, signature_url=None, fingerprint=None):
    """Fetch and authenticate an F-Droid index before extracting package hashes."""
    print(f"Fetching F-Droid index from: {index_url}")

    parsed = urllib.parse.urlparse(index_url)
    is_official = parsed.hostname in {"f-droid.org", "www.f-droid.org"}

    if is_official:
        signature_url = signature_url or f"{index_url}.asc"
        fingerprint = fingerprint or F_DROID_SIGNING_FINGERPRINT
    elif not signature_url or not fingerprint:
        raise ValueError(
            "Non-official F-Droid indexes require --fdroid-signature and "
            "--fdroid-fingerprint"
        )

    try:
        index_data = download_bytes(index_url)
        signature_data = download_bytes(signature_url)
        verify_gpg_signature(index_data, signature_data, fingerprint)

        data = json.loads(index_data.decode("utf-8"))
        packages = data.get("packages", {})
        baseline_items = {}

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
                        "version": latest_version.get("versionName"),
                    }

        print(
            f"[+] Authenticated F-Droid index; extracted "
            f"{len(baseline_items)} entries."
        )
        return baseline_items
    except Exception as e:
        print(f"[!] Error fetching/verifying F-Droid index: {e}", file=sys.stderr)
        raise SystemExit(1) from e


def fetch_github_release_baseline(repo_slug):
    """Queries GitHub Releases API for APK release metadata."""
    print(f"Fetching GitHub release metadata for: {repo_slug}")
    baseline_items = {}
    api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"

    try:
        req = urllib.request.Request(
            api_url,
            headers={
                "User-Agent": "APK-Auditor-Tool/1.0",
                "Accept": "application/vnd.github+json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            release_data = json.loads(response.read().decode("utf-8"))

        tag_name = release_data.get("tag_name", "unknown")
        for asset in release_data.get("assets", []):
            name = asset.get("name", "")
            if name.endswith(".apk"):
                baseline_items[name] = {
                    "tag": tag_name,
                    "download_url": asset.get("browser_download_url"),
                    "source": "github",
                }

        print(f"[+] Successfully extracted release assets for {repo_slug}.")
        return baseline_items
    except Exception as e:
        print(f"[!] Error fetching GitHub release data: {e}", file=sys.stderr)
        raise SystemExit(1) from e


def main():
    parser = argparse.ArgumentParser(
        description="Ingest authenticated upstream baselines for APK Auditor"
    )
    parser.add_argument(
        "-f",
        "--fdroid",
        help="URL to an F-Droid index JSON; official f-droid.org indexes are GPG-verified automatically",
        default=None,
    )
    parser.add_argument(
        "--fdroid-signature",
        help="Detached GPG signature URL for a non-default F-Droid index",
        default=None,
    )
    parser.add_argument(
        "--fdroid-fingerprint",
        help="Expected GPG signing-key fingerprint for a non-default F-Droid index",
        default=None,
    )
    parser.add_argument(
        "-g",
        "--github",
        help="GitHub repository slug (e.g., 'owner/repo')",
        default=None,
    )
    parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="Output JSON manifest file path",
    )
    args = parser.parse_args()

    if not args.fdroid and not args.github:
        print(
            "[!] Error: You must specify at least one source (--fdroid or --github).",
            file=sys.stderr,
        )
        sys.exit(1)

    combined_baseline = {
        "timestamp": datetime.datetime.now().isoformat(),
        "items": {},
    }

    if args.fdroid:
        fdroid_items = fetch_fdroid_baseline(
            args.fdroid,
            signature_url=args.fdroid_signature,
            fingerprint=args.fdroid_fingerprint,
        )
        combined_baseline["items"].update(fdroid_items)

    if args.github:
        github_items = fetch_github_release_baseline(args.github)
        combined_baseline["items"].update(github_items)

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
