# UNIGY SBOM Automation

Generates a validated CycloneDX SBOM for a UNIGY release with Syft and copies it
to this machine, with a manifest recording how it was produced.

## Generation rules

Agreed with Nikolay (the client's security lead). Rules 1-6 are stored as the approved
values in `config/approved-rules.json`, which must not change without his approval.
The script enforces all 10 rules, so a run cannot break one by accident.

| # | Rule | Enforced by |
|---|---|---|
| 1 | Scan target: `/opt/ipc` only | Rule check (before connecting) |
| 2 | Exclusion: `./cop/patch/**` (must start with `./` or Syft ignores it) | Rule check; an exclude without `./` is always rejected |
| 3 | `SYFT_FILE_METADATA_SELECTION=none` for every scan | Hard-coded in `scripts/remote/generate_sbom.sh`, not configurable |
| 4 | Output format: `cyclonedx-json@1.6` | Rule check; format checked on the server and locally |
| 5 | Syft version: exactly 1.57.2 | Rule check; the server script stops if Syft is another version |
| 6 | Source name `Unigy`, source version = the release (e.g. 6.2.1) | Rule check; the SBOM's name and version are checked on the server |
| 7 | Never overwrite an existing SBOM, on the server or locally | Server script and transfer stage refuse existing files |
| 8 | Zero `cop/patch` entries in the final SBOM | Generate stage fails if any are found |
| 9 | Valid CycloneDX with a serial number and metadata | Generate and local validation stages |
| 10 | Server and local SHA-256 must match after the copy | Transfer stage |

**Rule check.** Before connecting to the server, the script compares `ScanDir`, `Exclude`,
`OutputFormat`, `SyftVersion` and `ProductName` in `config/sbom.config.json` with
`config/approved-rules.json` (case-sensitive). If any differ, the run stops and lists each
difference; nothing is sent to the server. To run an approved deviation anyway:

```powershell
.\run-sbom.cmd -AllowScopeChange
```

The run then prints a warning, and the manifest records the rules used,
`"rulesCompliant": false`, the differences and `"scopeChangeAllowed": true`.
A normal run records `"rulesCompliant": true`.

## Project layout

```
unigy-sbom-automation/
├── run-sbom.cmd                     Double-click or run from a terminal
├── config/sbom.config.json          Server, release, scope, thresholds
├── config/approved-rules.json       Approved generation rules 1-6 (do not edit)
├── scripts/
│   ├── Invoke-SbomGeneration.ps1    Main script (runs on Windows)
│   └── remote/generate_sbom.sh      Runs on the UNIGY server over SSH
├── output/<release>/                SBOMs, manifests, LATEST.txt
└── logs/                            One log per run
```

## One-time setup

1. **SSH key login** (the script cannot type passwords). In PowerShell:

   ```powershell
   ssh-keygen -t ed25519
   type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh root@172.29.100.90 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
   ```

   Afterwards, `ssh root@172.29.100.90` must log in without a password prompt.

2. **Check the config** in `config/sbom.config.json` (server, release version).

## Running

```powershell
.\run-sbom.cmd                  # release from the config
.\run-sbom.cmd -Release 6.2.2   # another release
```

## What it does

| Stage | Checks |
|---|---|
| 1. Preflight | Config loads, config matches the approved rules, SSH key login works |
| 2. Generate (server) | Scan directory exists and is readable, Syft is the approved version, enough disk space, Syft scan, valid JSON, CycloneDX, serial number, metadata, product and release match, minimum component count, no `cop/patch` entries. Warns about duplicate components and missing versions or package URLs. |
| 3. Transfer | Copies to `output/<release>/`, size and SHA-256 match the server copy |
| 4. Validate local | Valid CycloneDX, same serial number and component count as the server copy |
| 5. Record | Writes `<sbom>.manifest.json` and updates `LATEST.txt` |

The run stops at the first failed stage and prints a summary. After a successful run it
prints the line for the SCA pipeline (it does not set it):

```powershell
$env:DT_SBOM_FILE = "C:\...\output\<release>\UNIGY-<MM>-<DD>.json"
```

## Outputs

For each run, in `output/<release>/`:

- `UNIGY-<MM>-<DD>.json`: the SBOM, unchanged from the server, named after the day it was
  generated (e.g. `UNIGY-12-01.json`). A later run on the same day gets `UNIGY-12-01-2.json`,
  then `-3`, and so on. Keep this name: the manifest, `LATEST.txt` and the register use it
- `UNIGY-<MM>-<DD>.manifest.json`: run ID, server file name, serial number, SHA-256,
  size, Syft version, scope, generation time, component counts, the rules used and
  `rulesCompliant`
- `LATEST.txt`: the filename of the most recent SBOM for that release

And in `output/`:

- `SBOM_Register.xlsx`: one row per SBOM with every detail from its manifest (UUID, file,
  size, SHA-256, format, Syft version, scope, generation time, component counts, rule
  compliance, server and local paths) and whether the file is still present. It is rebuilt
  from all manifests after every run, so rows are never lost; manual edits are replaced.
  If the workbook is open in Excel during a run, the run still succeeds with a warning;
  close Excel and run `.\scripts\Update-SbomRegister.ps1`. Keep the original SBOM file
  names: a renamed SBOM shows as "not present".

A copy of `SBOM_Register.xlsx` is also saved to the folder in `RegisterCopyDir` in
`config/sbom.config.json` (default `%USERPROFILE%\Downloads`). Only `SBOM_Register.xlsx`
in that folder is written; other files there are never touched. Remove the setting to
turn the copy off.

On the server, each SBOM and its Syft log are kept in `/root/sbom/`.

## Safety

- Every SBOM gets a unique name: `UNIGY-<MM>-<DD>[-n].json` locally and
  `unigy_<release>_<timestamp>_SBOM.json` on the server (both recorded in the manifest).
  Nothing is overwritten, on the server or locally.
- The SHA-256 changes on every scan (Syft writes a new serial number and timestamp),
  so compare hashes only within the same run. The manifest records the correct one.
- A failed online update check from Syft is normal on the server (no internet access)
  and does not affect the scan.
