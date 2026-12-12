# Hardware Testing Cycle & Baseline Protocol

Each release candidate (`vX.Y.Z-rc.N` or `vX.Y.Z-test.N`) publishes a GitHub Prerelease containing `Release` and `Debug` kext archives, `Verify-T2TahoeFixup-Baseline.command`, `SHA256SUMS.txt`, and SLSA build provenance, along with a `Test Cycle: <tag>` tracking issue covering all 10 dropped Intel T2 models and native Tahoe T2 dormancy.

## Safety Prerequisites

- Test on an external USB volume or dedicated test partition with an external USB OpenCore EFI (`WriteFlash=False`, `LauncherOption=Disabled`) so your internal macOS volume and NVRAM remain untouched.
- Keep a known-working OpenCore EFI backup before swapping `T2TahoeFixup.kext`.
- Keep macOS Startup Security Utility set to **No Security** (`AppleSecureBootPolicy == 0x00`) when testing installer, UpdateBrain, or Cryptex1 verification paths; `T2TahoeFixup` intentionally guards its NVRAM identity overrides off under Medium or Full Security.

## 1. Download and Verify an RC Build

Replace `<TAG>` and `<VERSION>` with the active test cycle tag (for example `v1.1.8-rc.1` / `1.1.8`):

```sh
curl -fsSLO https://github.com/cook0001/T2TahoeFixup/releases/download/<TAG>/T2TahoeFixup-<VERSION>-Release.zip
curl -fsSLO https://github.com/cook0001/T2TahoeFixup/releases/download/<TAG>/T2TahoeFixup-<VERSION>-Debug.zip
curl -fsSLO https://github.com/cook0001/T2TahoeFixup/releases/download/<TAG>/Verify-T2TahoeFixup-Baseline.command
curl -fsSLO https://github.com/cook0001/T2TahoeFixup/releases/download/<TAG>/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt
```

Install the `Debug` kext (with `-t2dbg` in `boot-args`) when testing a new RC so `t2fixup` initialization and hook logs are captured; use `Release` for steady-state verification.

## 2. Run the On-Machine Baseline Script

After booting macOS Tahoe with the RC kext, run the read-only verifier in Terminal:

```sh
zsh ./Verify-T2TahoeFixup-Baseline.command --tag <TAG>
```

The script never writes to NVRAM or disk (unless `--out <path>` is passed) and never reads serial numbers, MLB, ROM, hardware UUIDs, or `ApECID`. It checks:

1. macOS/Darwin 25 version and real T2 hardware identity (`ApBoardID`, `HardwareModel`, `board-id`) independent of SMBIOS spoofing.
2. Loaded `T2TahoeFixup` and `Lilu` versions, active initialization on dropped T2 models, or dormancy on natively supported 2019-2020 T2 Macs.
3. Native `board-id` preservation (without `-t2spoofboard`) and attachment of `X86PlatformPlugin`, `AppleGraphicsPowerManagement`, laptop `TopCase` drivers, and `AppleMuxControl2` on dual-GPU models.
4. Active hardware SEP and `AppleCredentialManager` (without `-t2acmfallback`).
5. Persistent NVRAM cleanliness (no unqualified `bridge-model` or `BridgeOSHardwareModel` keys leaked to flash).
6. Process-scoped spoof isolation (`kern.hv_vmm_present=0` and unspoofed `ApBoardID` in a normal shell).
7. `AppleSecureBootPolicy` state and any recent `BuildManifest.plist` or scoped NVRAM override logs.

## 3. Manual Interactive Checks

Alongside the automated script, verify and note any regressions in:

- Login password, Touch ID (where equipped), Keychain unlock, and FileVault unlock without `-t2acmfallback`.
- Sleep/wake, idle power and fan behavior, laptop keyboard/trackpad, and GPU switching on dual-GPU models (`MacBookPro15,1`, `MacBookPro15,3`) without `-t2spoofboard`.
- Any opt-in fallback flag required (`-t2acmfallback` or `-t2spoofboard`) if default boot or install fails; mark such reports `PASS with workaround`.
- Optional Stage 1 / Stage 2 external-volume Tahoe install or point-release update, checking Cryptex/Splat verification and `BuildManifest.plist` handling.

## 4. Collect Redacted Diagnostics (Recommended on Any Failure or Workaround)

Use [PatchCraft Diagnostics](https://github.com/cook0001/PatchCraft-Diagnostics/releases/latest) with `--redact-identifiers` before attaching bundles to a public GitHub issue.

Normal macOS Terminal:

```sh
curl -fsSLO https://github.com/cook0001/PatchCraft-Diagnostics/releases/latest/download/Collect-PatchCraft-Diagnostics.command
curl -fsSLO https://github.com/cook0001/PatchCraft-Diagnostics/releases/latest/download/SHA256SUMS.txt
grep Collect-PatchCraft-Diagnostics.command SHA256SUMS.txt | shasum -a 256 -c -
zsh ./Collect-PatchCraft-Diagnostics.command --redact-identifiers
```

macOS Recovery Terminal (writing onto a mounted USB drive `<DriveName>`):

```sh
cd /Volumes/<DriveName>
curl -fsSLO https://github.com/cook0001/PatchCraft-Diagnostics/releases/latest/download/Collect-PatchCraft-Diagnostics.command
curl -fsSLO https://github.com/cook0001/PatchCraft-Diagnostics/releases/latest/download/SHA256SUMS.txt
grep Collect-PatchCraft-Diagnostics.command SHA256SUMS.txt | shasum -a 256 -c -
zsh ./Collect-PatchCraft-Diagnostics.command --terminal --redact-identifiers --out /Volumes/<DriveName>
```

If Recovery has no networking, export `Collect-PatchCraft-Diagnostics.command` to a USB drive from the signed PatchCraft Diagnostics app (`Logs & Tools -> Export Collector Script for Recovery...`).

## 5. Submit Your Hardware Test Report & Release Promotion

Open a [Hardware Test Report](https://github.com/cook0001/T2TahoeFixup/issues/new?template=hardware_test_report.yml) issue and paste the complete `<!-- t2fixup-baseline:start --> ... <!-- t2fixup-baseline:end -->` output block.

- The matching `Test Cycle: <tag>` issue updates automatically (`Reported PASS`, `Reported PASS (workaround)`, or `FAIL`).
- After reviewing the baseline output and logs, a maintainer adds the `verified-report` label to promote a passing report to `Verified PASS`.
- Stable releases (`vX.Y.Z`) enforce a soft hardware gate requiring at least **2 distinct dropped T2 models** with `Verified PASS` (on matching kext version `X.Y.Z`) and **0 open `FAIL` reports** across that version's RC cycles. Maintainers can override the gate for urgent fixes via `workflow_dispatch` (`skip_test_gate=true`).
