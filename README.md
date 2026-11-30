# APK Integrity Kit

Android/Termux tooling for APK integrity auditing, hashing, baseline generation, and verification.

## What it does

- Audit a single APK or scan installed APKs across the device.
- Calculate SHA-256 hashes consistently across the toolkit.
- Generate and verify local integrity baselines.
- Consume authenticated upstream baselines where supported.
- Export structured JSON audit results.

## Requirements

- Android with Termux
- Python 3
- A working `suro` execution backend for operations that require elevated Android shell access
- `gpg` for authenticated F-Droid baseline retrieval

The toolkit invokes `suro` as an execution backend. The backend is environment-specific and is not included in this repository. Depending on the environment, the backend may use Shizuku/Rish or another mechanism.

Verify the expected executable with:

```sh
command -v suro
```

`suro` is optional on desktop Linux. On Termux/Android it is the execution backend, expected by default at `/data/data/com.termux/files/usr/bin/suro`; override its location with the `SURO_PATH` environment variable.

## Usage

### Audit one APK

```sh
python3 audit_apk_all_in_one.py /path/to/app.apk
```

### Audit installed APKs

```sh
python3 audit_apk_all_in_one.py
```

### Generate a baseline

```sh
python3 generate_baseline.py
```

### Verify against a baseline

```sh
python3 verify_baseline.py
```

See the individual scripts for their current arguments and behavior.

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
