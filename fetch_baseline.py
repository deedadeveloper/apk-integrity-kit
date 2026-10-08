#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from suro_utils import atomic_write_json

F_DROID_SIGNING_FINGERPRINT = "802A9799016112346E1FEFF47A029E54DD5DCE7A"
F_DROID_KEY_URL = (
    "https://keys.openpgp.org/vks/v1/by-fingerprint/"
    f"{F_DROID_SIGNING_FINGERPRINT}"
)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def download_bytes(url):
    request = urllib.request.Request(url, headers={"User-Agent": "APK-Auditor-Tool/1.1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def download_sha256(url):
    """Stream a release APK to a temporary file and return its SHA-256 without buffering it."""
    request = urllib.request.Request(url, headers={"User-Agent": "APK-Auditor-Tool/1.1"})
    digest = hashlib.sha256()
    total = 0
    with tempfile.TemporaryFile() as temporary:
        with urllib.request.urlopen(request, timeout=30) as response:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                temporary.write(chunk)
                digest.update(chunk)
                total += len(chunk)
        if total == 0:
            raise ValueError(f"Downloaded empty release asset: {url}")
    return digest.hexdigest(), total


def verify_gpg_signature(data, signature, fingerprint):
    """Verify a detached signature with an isolated temporary keyring."""
    if shutil.which("gpg") is None:
        raise RuntimeError("gpg is required for signed F-Droid baseline ingestion")
    normalized = fingerprint.replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40,64}", normalized):
        raise ValueError("Expected a full hexadecimal OpenPGP fingerprint")

    with tempfile.TemporaryDirectory(prefix="apk-auditor-gpg-") as gnupg_home:
        os.chmod(gnupg_home, 0o700)
        key_url = (
            F_DROID_KEY_URL
            if normalized == F_DROID_SIGNING_FINGERPRINT
            else "https://keys.openpgp.org/vks/v1/by-fingerprint/" + urllib.parse.quote(normalized)
        )
        key_data = download_bytes(key_url)
        imported = subprocess.run(
            ["gpg", "--homedir", gnupg_home, "--batch", "--import"],
            input=key_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        )
        print(imported.stderr.decode("utf-8", errors="replace").strip())
        fingerprints = subprocess.run(
            ["gpg", "--homedir", gnupg_home, "--batch", "--with-colons", "--fingerprint"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True,
        )
        imported_fingerprints = {
            line.split(":")[9].upper()
            for line in fingerprints.stdout.splitlines()
            if line.startswith("fpr:") and len(line.split(":")) > 9
        }
        if normalized not in imported_fingerprints:
            raise RuntimeError("Imported OpenPGP fingerprint does not match the expected fingerprint")

        with tempfile.TemporaryDirectory(prefix="apk-auditor-fdroid-") as work_dir:
            index_path = Path(work_dir) / "index.json"
            signature_path = Path(work_dir) / "index.json.asc"
            index_path.write_bytes(data)
            signature_path.write_bytes(signature)
            verified = subprocess.run(
                ["gpg", "--homedir", gnupg_home, "--batch", "--status-fd", "1",
                 "--verify", str(signature_path), str(index_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            if verified.returncode:
                raise RuntimeError(f"GPG signature verification failed: {verified.stderr.strip()}")
            signer_matches = False
            for line in verified.stdout.splitlines():
                if not line.startswith("[GNUPG:] VALIDSIG "):
                    continue
                fields = line.split()
                # VALIDSIG field 2 is the signing key (possibly a subkey); the
                # optional final field is the primary-key fingerprint.
                fingerprints_reported = {field.upper() for field in fields[2:3]}
                if len(fields) >= 12:
                    fingerprints_reported.add(fields[-1].upper())
                if normalized in fingerprints_reported:
                    signer_matches = True
                    break
            if not signer_matches:
                raise RuntimeError(
                    "Signature is valid, but neither the signing-key nor reported primary-key "
                    "fingerprint matches the expected fingerprint."
                )
    print(f"[+] GPG signature verified against {normalized}")


def fetch_fdroid_baseline(index_url, signature_url=None, fingerprint=None):
    """Authenticate an F-Droid index, then return validated package SHA-256 entries."""
    parsed = urllib.parse.urlparse(index_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("F-Droid index URL must use HTTPS")
    is_official = parsed.hostname.lower() in {"f-droid.org", "www.f-droid.org"}
    if is_official:
        signature_url = signature_url or f"{index_url}.asc"
        fingerprint = fingerprint or F_DROID_SIGNING_FINGERPRINT
    elif not signature_url or not fingerprint:
        raise ValueError("Non-official indexes require --fdroid-signature and --fdroid-fingerprint")
    if urllib.parse.urlparse(signature_url).scheme != "https":
        raise ValueError("F-Droid signature URL must use HTTPS")

    index_data = download_bytes(index_url)
    signature_data = download_bytes(signature_url)
    verify_gpg_signature(index_data, signature_data, fingerprint)
    data = json.loads(index_data.decode("utf-8"))
    packages = data.get("packages", {})
    items = {}
    for package, versions in packages.items():
        if not versions:
            continue
        latest = versions[0]
        binaries = latest.get("binaries", [])
        if not binaries:
            continue
        digest = binaries[0].get("hash")
        if isinstance(digest, str) and SHA256_RE.fullmatch(digest):
            items[package] = {
                "sha256": digest.lower(),
                "source": "fdroid",
                "version": latest.get("versionName"),
            }
    print(f"[+] Authenticated F-Droid index; extracted {len(items)} valid hashes.")
    return items


def fetch_github_release_artifacts(repo_slug):
    """Return release APK asset hashes separately; filenames are not Android package IDs."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_slug):
        raise ValueError("GitHub repository must be supplied as owner/repo")
    api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"
    request = urllib.request.Request(
        api_url,
        headers={"User-Agent": "APK-Auditor-Tool/1.1", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        release = json.loads(response.read().decode("utf-8"))
    artifacts = {}
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        url = asset.get("browser_download_url")
        if not name.lower().endswith(".apk") or not url:
            continue
        digest, size = download_sha256(url)
        artifacts[name] = {
            "sha256": digest,
            "size_bytes": size,
            "tag": release.get("tag_name", "unknown"),
            "source": "github",
            "download_url": url,
        }
    print(f"[+] Hashed {len(artifacts)} GitHub release APK assets.")
    return artifacts


def main():
    parser = argparse.ArgumentParser(description="Fetch and authenticate upstream APK metadata")
    parser.add_argument("-f", "--fdroid", help="HTTPS F-Droid index JSON URL")
    parser.add_argument("--fdroid-signature", help="Detached signature URL for a non-default index")
    parser.add_argument("--fdroid-fingerprint", help="Expected full signing-key fingerprint")
    parser.add_argument("-g", "--github", help="GitHub repository slug, owner/repo")
    parser.add_argument("-o", "--output", required=True, help="Output JSON manifest")
    args = parser.parse_args()
    if not args.fdroid and not args.github:
        parser.error("specify at least one source: --fdroid or --github")

    manifest = {
        "schema_version": 1,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "items": {},
        "artifacts": {},
        "metadata": {
            "complete": True,
            "note": "items are package-name keyed; artifacts are release-file-name keyed and are not device package baselines",
        },
    }
    if args.fdroid:
        manifest["items"].update(fetch_fdroid_baseline(
            args.fdroid, signature_url=args.fdroid_signature, fingerprint=args.fdroid_fingerprint
        ))
    if args.github:
        manifest["artifacts"].update(fetch_github_release_artifacts(args.github))
    if not manifest["items"] and not manifest["artifacts"]:
        raise SystemExit("[!] No valid hashes found; refusing to write an empty manifest.")
    try:
        atomic_write_json(args.output, manifest, indent=2)
    except OSError as exc:
        print(f"[!] Failed to write manifest: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print(f"[+] Manifest atomically saved to {Path(args.output).resolve()}")


if __name__ == "__main__":
    main()
