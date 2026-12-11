# APK Integrity Kit

Android/Termux tooling for APK integrity auditing, hashing, baseline generation, and verification.

## Why

Installed APKs can be replaced or modified without any visible change. This toolkit answers one question with evidence instead of guessing: does what's on the device right now match a known-good baseline? Hash what's installed, compare it against a baseline, and get a structured answer.

## What it does

- Audit a single APK or scan every installed APK on the device.
- Calculate SHA-256 hashes consistently across the toolkit.
- Generate a local integrity baseline of the device's installed apps.
- Verify the device against a baseline and report what changed.
- Ingest authenticated upstream baselines (F-Droid indexes, GPG-verified; GitHub releases).
- Export structured JSON audit results validated against `audit_schema.json`.

## Requirements

- Android with Termux
- Python 3
- A working `suro` execution backend for operations that require elevated Android shell access
- `gpg` — only needed for authenticated F-Droid baseline retrieval

The toolkit invokes `suro` as an execution backend. The backend is environment-specific and is not included in this repository. Depending on the environment, the backend may use Shizuku/Rish or another mechanism.

Verify the expected executable with:

```sh
command -v suro
```

The current toolkit expects `suro` at `/data/data/com.termux/files/usr/bin/suro`.

## Quickstart

```sh
git clone https://github.com/deedadeveloper/apk-integrity-kit.git
cd apk-integrity-kit
python audit_apk_all_in_one.py
```

## Usage

### Audit one APK

```sh
python audit_apk_all_in_one.py /path/to/app.apk -o audit_results.json
```

### Audit all installed APKs

```sh
python audit_apk_all_in_one.py -o audit_results.json
```

Without a path, the toolkit lists installed packages with `pm list packages -f` (through `suro`) and hashes each one. Each result carries a `status` of `success`, `error`, or `inaccessible` — protected paths report `inaccessible` instead of failing the run.

### Generate a baseline

```sh
python generate_baseline.py
```

Scans installed packages and writes `baseline_manifest.json`. Split APKs are hashed per component and combined deterministically, so the same app always produces the same baseline hash; `.apex` packages are included.

### Verify against a baseline

```sh
python verify_baseline.py -b baseline_manifest.json
```

Re-hashes what's installed now and reports what matches, what changed, and what's missing or new.

### Fetch an upstream baseline

```sh
python fetch_baseline.py -f https://f-droid.org/repo/index-v1.json -o upstream_baseline.json
```

Official f-droid.org indexes are GPG-verified automatically against the F-Droid signing key. For a non-default index, pass `--fdroid-signature` and `--fdroid-fingerprint`. GitHub releases work as a source too:

```sh
python fetch_baseline.py -g owner/repo -o upstream_baseline.json
```

### Example result

```json
{
  "timestamp": "2026-11-30T10:30:00",
  "scan_type": "full_device",
  "items": [
    {
      "package": "com.example.app",
      "path": "/data/app/com.example.app/base.apk",
      "status": "success",
      "sha256": "9f86d081884c7d659a2feaa0c55ad015...",
      "error": null
    }
  ]
}
```

Results follow `audit_schema.json` (`APKAuditResult`).

## Project structure

- `audit_apk_all_in_one.py` — main audit/orchestration entry point
- `audit_auditor.py` — structured audit and schema validation
- `audit_schema.json` — audit result schema
- `hashchecker.py` — shared SHA-256 hashing
- `scan_apks.py` — APK discovery and scanning
- `generate_baseline.py` — baseline generation
- `verify_baseline.py` — baseline verification
- `fetch_baseline.py` — authenticated upstream baseline retrieval
- `suro_utils.py` — execution-backend adapter
- `baseline_manifest.json` — local baseline data
- `audit_results.json` — example/current audit output

## Upstream licensing and attribution

This project uses a customized `suro` execution wrapper derived from **Rish**, the Android shell interface published by RikkaApps as part of the Shizuku project. Rish is documented by RikkaApps as an interface for interacting with a shell running in a high-privilege daemon; Shizuku and Sui are supported backends.

The upstream Shizuku repository states that its code files are licensed under **Apache License 2.0**, with additional restrictions under Apache 2.0 section 6. In particular, RikkaApps prohibits use of the Shizuku launcher artwork except for displaying Shizuku itself, and prohibits using `Shizuku` as an app name, `moe.shizuku.privileged.api` as an application ID, or `moe.shizuku.manager.permission.*` permissions.

This repository does **not** claim authorship of the upstream Rish/Shizuku implementation. The customized execution wrapper is identified as upstream-derived; the APK integrity, hashing, auditing, baseline, verification, schema, and orchestration tooling in this repository is separate project code.

Upstream project:

- RikkaApps/Shizuku: https://github.com/RikkaApps/Shizuku
- Rish documentation: https://github.com/RikkaApps/Shizuku-API/tree/master/rish

When distributing the upstream-derived wrapper, retain the applicable Apache License 2.0 notices and comply with its terms and restrictions.

## Status

This is an Android/Termux-focused toolkit and remains environment-specific. Protected Android paths may require the configured execution backend.
