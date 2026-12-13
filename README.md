# T2TahoeFixup

Open-source Lilu kernel extension supporting Intel T2 Macs dropped from macOS Tahoe (Darwin 25).

> [!WARNING]
> **Do not install the Safari 27.2 update on macOS Tahoe if your EFI still uses `T2TahoeFixup 1.1.8` (bundled in `BridgePatcher 4.0.0 beta 1` / `4.0.0.2001000` and `4.0.0 beta 2` / `4.0.0.2002000`).**
> Safari 27.2 (`Safari27.2TahoeAuto.pkg`) stages a down-level Safari Cryptex (`volume_type 4`) whose `BORD` check fails on the next reboot (`BORD: 13` / `ignite() returned 80`) under `1.1.8` and `1.1.7`. Pause automatic updates until you update `T2TahoeFixup.kext` to [`v1.1.9`](https://github.com/cook0001/T2TahoeFixup/releases/tag/v1.1.9). Systems already hitting `ignite() returned 80` can be recovered without wiping by replacing `EFI/OC/Kexts/T2TahoeFixup.kext` with `v1.1.9`.

## Scope

When a dropped T2 Mac boots or installs macOS Tahoe, `T2TahoeFixup` performs six roles:

1. Preserves native hardware SEP/credential handling by default, with an opt-in software fallback (`-t2acmfallback`) in `AppleCredentialManager` if a specific T2 system requires decoupling from SEP power management.
2. Publishes the active target bridge model (`bridge-model`, `BridgeOSHardwareModel`, `target-type`, `DeviceClass`) in-memory across IODeviceTree and matching IOService entries without writing to persistent NVRAM flash (`IODeviceTree:/options`) and while keeping the Mac's native `board-id` intact (opt in to global `board-id` spoofing via `-t2spoofboard`).
3. Spoofs `kern.hv_vmm_present=1`, `hw.model`, and `hw.target` selectively for macOS installer and update daemons.
4. Returns the active target's `ApBoardID`, `HardwareModel` (under Apple Secure Boot GUID `94B73556-2197-4702-82A8-3E1337DAFBFB`), and `BridgeOSHardwareModel` (under Apple Vendor GUID `4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14`) on in-memory `AppleEFINVRAM` (and `IODTNVRAM` fallback) reads strictly when `AppleSecureBootPolicy == 0x00` (`No Security`) and only for MSU, installer, Bootability, and Cryptex verification processes (excluding firmware/bridgeOS updaters, `kernel_task`, and diagnostics) so Apple-signed Cryptex1/Splat global tickets (`apticket.<target>.im4m`), `AMAuthInstallBundle` lookups, and MobileAsset/Bootability target lookups resolve consistently.
5. Aliases dropped board-ID and bridge-model manifest paths at the VFS layer and dynamically clones all `BuildManifest.plist` identity variants with each dropped model's real `ApBoardID`, `DeviceClass`, `Ap,Target`, and `Ap,TargetType` (falling back to a shadow manifest when the source volume is read-only).
6. Redirects read-only `wifiFirmwareLoader` lookups for dropped `BCM4355` (`C-4355__*`) and `BCM4377b` (`C-4377__*`) firmware paths from `/usr/share/firmware/wifi/` to SSV-safe `/usr/local/share/firmware/wifi/` (permitted by Apple's stock `wifiFirmwareLoader` sandbox profile) so Wi-Fi firmware can load without modifying the sealed system volume, and on those five dropped-Wi-Fi T2 models guards `AppleBCMWLANCoreMac` dynamic UCM Bluetooth-coexistence profile ioctls (`btc_profile` / `btc_profile_active`) with `kIOReturnUnsupported` so older donor firmware does not trigger a `BCME_BADLEN` watchdog reset.

`AppleImage4` trust evaluation and signature/digest checks are never bypassed; `_img4_firmware_execute` is only observed read-only to thread-scope `ApBoardID` for non-relaxed x86 Cryptex1 descriptors (`__img4_chip_cryptex1_boot_x86` / `__img4_chip_cryptex1_generic_x86`) when `AppleSecureBootPolicy == 0x00`, while sealed ARV root-hash authentication remains handled in boot configuration.

## Supported Dropped T2 Models

- `MacBookPro15,1` (`Mac-937A206F2EE63C01` / `j680ap`)
- `MacBookPro15,2` (`Mac-827FB448E656EC26` / `j132ap`)
- `MacBookPro15,3` (`Mac-1E7E29AD0135F9BC` / `j780ap`)
- `MacBookPro15,4` (`Mac-53FDB3D8DB8CA971` / `j213ap`)
- `MacBookPro16,3` (`Mac-E7203C0F68AA0004` / `j223ap`)
- `iMacPro1,1` (`Mac-7BA5B2D9E42DDD94` / `j137ap`)
- `MacBookAir8,1` (`Mac-827FAC58A8FDFA22` / `j140kap`)
- `MacBookAir8,2` (`Mac-226CB3C6A851A671` / `j140aap`)
- `MacBookAir9,1` (`Mac-0CFF9C7C2B63DF8D` / `j230kap`)
- `Macmini8,1` (`Mac-7BA5B2DFE22DDD8C` / `j174ap`)

Genuine natively supported T2 Macs running their own board IDs remain dormant unless forced.

## Boot Arguments

- `-t2tahoefixupoff` / `-t2off`: Disable the kext.
- `-t2tahoefixupdbg` / `-t2dbg`: Enable verbose diagnostic logging.
- `-t2tahoefixupbeta` / `-t2beta`: Allow loading on unsupported/beta OS configurations via Lilu.
- `-t2tahoeforce`: Force active mode even if native model checks match.
- `-t2tahoedormant`: Keep all hooks (ACM fallback, sysctl, IOKit identity, and VFS) dormant.
- `-t2acmfallback`: Opt in to software SEP/credential fallback hooks in `AppleCredentialManager` (disabled by default so real T2 hardware SEP remains active).
- `-t2noacmfix`: Force `AppleCredentialManager` hooks off (overrides `-t2acmfallback`).
- `-t2spoofboard`: Opt in to globally overwriting `board-id` in IODeviceTree/IOService (disabled by default so `X86PlatformPlugin`, `AGPM`, `TopCaseV2`, and `AppleMuxControl2` keep native chassis tables).
- `-t2noapboardfix`: Disable the process-scoped `AppleEFINVRAM` / `IODTNVRAM` `ApBoardID` and `HardwareModel` overrides for MSU/Cryptex verification.
- `-t2novfs`: Disable VFS manifest aliasing and `BuildManifest.plist` patching.
- `-t2nobtcoexfix`: Disable the `AppleBCMWLANCoreMac` UCM Bluetooth-coexistence (`btc_profile`) guard on dropped-Wi-Fi T2 models.
- `t2tahoe-bridge=<model>`: Override the target bridge model (default `j214kap`; `x86legacyap` / `0xF0` is also supported).
- `t2tahoe-board=<board-id>`: Override the target board ID (default `Mac-5F9802EFE386AA28`).

## Companion SSV-Safe Wi-Fi Kexts (`wifi/`)

Status: `BCM4355` (`pci14e4,43dc`, `C-4355__s-C1`: `MacBookAir8,1`, `MacBookAir8,2`) is hardware-verified on `MacBookAir8,2` running macOS Tahoe 26.7.3 (Wi-Fi, Bluetooth coexistence, and sleep/wake with SSV intact). The second dropped Wi-Fi chip, `BCM4377b` (`pci14e4,4488`, `C-4377__s-*`: `MacBookPro15,4`, `MacBookPro16,3`, `MacBookAir9,1`), has not been hardware-tested yet and does not yet have donor SHA-256 digests populated in `T2WLANHashstore.kext` (tracking issue: https://github.com/bridgepatcher/BridgePatcher/issues/1020).

For the five dropped T2 models whose Broadcom PCI IDs and firmware were removed in macOS Tahoe (`BCM4355` `pci14e4,43dc`: `MacBookAir8,1`, `MacBookAir8,2`; `BCM4377b` `pci14e4,4488`: `MacBookPro15,4`, `MacBookPro16,3`, `MacBookAir9,1`), `wifi/` provides:

- `T2WLANInjector.kext`: Codeless `Info.plist` injector restoring `pci14e4,43dc` and `pci14e4,4488` matching on stock `AppleBCMWLANBusInterfacePCIeMac.kext`.
- `T2WLANHashstore.kext`: Clean-room `IOImageLoaderHashstore` subclass preserving Apple's SHA-256 verification on `/usr/local/share/firmware/wifi/` without redistributing proprietary firmware binaries. `wifi/T2WLANHashstore/hashstore_table.inc` currently includes the verified `C-4355__s-C1` SHA-256 manifest (`wifi/manifests/c-4355-s-c1.json`); regenerate from local Sonoma/Sequoia `C-4355__s-*` and `C-4377__s-*` firmware directories (or a verified JSON digest manifest) using `wifi/scripts/generate_hashstore_table.py`.

## Building

Requires Xcode command line tools (`clang++`, `strip`, `zip`) plus `MacKernelSDK` and the `Lilu` debug SDK (fetched into the repository root by `make deps`):

```sh
make deps && make test && make all && make test-wifi
```

Outputs `Release`, `Debug`, and `wifi` kext bundles and zip archives under `build/`.

## Versioning and Test Builds

`Makefile` (`VERSION`) and `Info.plist` hold the latest released `X.Y.Z` version (single digits per component for Lilu's `parseModuleVersion`). Feature and fix PRs leave those files unchanged so PRs can be merged individually or folded together without version conflicts; CI enforces this unless a PR carries the `release` label.

At build time, `.github/scripts/compute_build_version.py` computes an XNU-valid kext version (`OSKextParseVersionString`) and build tag (`T2TahoeFixupBuild` in `Info.plist` and the startup kernel log):

- **Pull requests:** `<next>d<N>` (e.g. `1.1.8d4` for PR #4 while `main` is `1.1.7`, rolling `1.1.9` to `1.2.0d<N>`) with archive `T2TahoeFixup-<ver>-pr<N>-<sha>-{Release,Debug}.zip`.
- **Unreleased `main` commits (solo or folded merges before tagging):** `<next>b<commits>` (e.g. `1.1.8b2`), sorting strictly above PR `d` builds and below the final release.
- **Release candidate tags (`vX.Y.Z-rc.N`):** `X.Y.Zfc<N>`.
- **Final releases (`vX.Y.Z` / release-bump commit):** `X.Y.Z` (e.g. `1.1.8`), bumped once in `Makefile` and `Info.plist`. BridgePatcher `main` tracks final `X.Y.Z` releases, while `d`/`b`/`fc` bundles can be used for manual EFI testing or draft PRs.

To reproduce a test build locally:

```sh
make all BUILD_VERSION=1.1.8d4 BUILD_TAG=pr4-local ARCHIVE_TAG=pr4-local
```

## Hardware Testing Cycle

See [TESTING.md](TESTING.md) for the RC prerelease testing protocol, the read-only `Verify-T2TahoeFixup-Baseline.command` verification script, and how to submit a `Hardware Test Report` issue.

## Credits and Attribution

- **Matteo Iaccarino (`@matteoiacca`)**: Original creator and author of `T2TahoeFixup` (`1.0.x`), including the initial dropped-T2 Lilu hooking design, boot arguments, and `org.t2tahoefixup.T2TahoeFixup` bundle specification.
- **Daniel Cook (`@cook0001`)**: `1.1.x` open-source implementation, `BuildManifest.plist` identity-cloning engine, `AppleEFINVRAM` and native SEP/`board-id` handling, and companion SSV-safe Wi-Fi kexts (`T2WLANInjector.kext` and `T2WLANHashstore.kext`).
- **Yan Zhaltkevich (`@yan-zhaltkevich`)**: Manifest parser unit tests and Stage 2 audit.
