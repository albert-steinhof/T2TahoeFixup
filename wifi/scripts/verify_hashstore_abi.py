#!/usr/bin/env python3
"""Verify compiled T2WLANHashstore.kext ABI against live macOS IOImageLoader.kext.

Checks:
  1. Valid Info.plist XML and required IOKit personalities/libraries for both
     T2WLANHashstore.kext and T2WLANInjector.kext.
  2. T2WLANHashstore vtable places requestImageLoad at +0x860 and
     requestImageVerify at +0x868, matching live IOImageLoaderHashstore.
  3. Every IOImageLoader* external symbol imported by T2WLANHashstore is
     exported by live IOImageLoader.kext.
"""

from __future__ import annotations

import argparse
import pathlib
import plistlib
import struct
import subprocess
import sys


def _extract_x86_64_slice(raw: bytes) -> bytes:
    if len(raw) >= 8 and struct.unpack(">I", raw[:4])[0] == 0xCAFEBABE:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for i in range(nfat):
            cputype, _, off, size, _ = struct.unpack(">IIIII", raw[8 + i * 20 : 28 + i * 20])
            if cputype == 0x01000007:
                return raw[off : off + size]
        raise SystemExit("No x86_64 slice in fat Mach-O")
    return raw


def check_plists(hashstore_plist: pathlib.Path, injector_plist: pathlib.Path) -> None:
    hs = plistlib.loads(hashstore_plist.read_bytes())
    assert hs["CFBundleIdentifier"] == "org.t2tahoefixup.T2WLANHashstore"
    assert hs["OSBundleLibraries"]["com.apple.driver.IOImageLoader"] == "1.0"
    personalities = hs["IOKitPersonalities"]
    expected_slots = {
        "T2WLANHashstore": 0,
        "T2WLANHashstoreSet1": 1,
        "T2WLANHashstoreSet2": 2,
        "T2WLANHashstoreSet3": 3,
    }
    assert set(personalities.keys()) == set(expected_slots.keys()), (
        f"Unexpected T2WLANHashstore personalities: {sorted(personalities.keys())}"
    )
    match_categories: set[str] = set()
    for name, expected_set in expected_slots.items():
        pers = personalities[name]
        assert pers["CFBundleIdentifier"] == "org.t2tahoefixup.T2WLANHashstore"
        assert pers["IOClass"] == "T2WLANHashstore"
        assert pers["IOProviderClass"] == "IOImageLoader"
        assert pers["IOPropertyMatch"]["consumer-id"] == "com.apple.driver.AppleBCMWLANCore"
        cat = pers.get("IOMatchCategory")
        assert isinstance(cat, str) and cat, f"Missing IOMatchCategory on {name}"
        assert cat not in match_categories, f"Duplicate IOMatchCategory {cat!r}"
        match_categories.add(cat)
        set_idx = pers.get("T2HashstoreSet")
        assert type(set_idx) is int and set_idx == expected_set, (
            f"Unexpected T2HashstoreSet on {name}: {set_idx!r}"
        )

    inj = plistlib.loads(injector_plist.read_bytes())
    assert inj["CFBundleIdentifier"] == "org.t2tahoefixup.T2WLANInjector"
    assert "CFBundleExecutable" not in inj
    ipers = inj["IOKitPersonalities"]["80211PCI-T2Legacy"]
    assert ipers["CFBundleIdentifier"] == "com.apple.driver.AppleBCMWLANBusInterfacePCIeMac"
    assert ipers["IOClass"] == "AppleBCMWLANBusInterfacePCIe"
    assert ipers["IOProviderClass"] == "IOPCIDevice"
    assert set(ipers["IONameMatch"]) == {"pci14e4,43dc", "pci14e4,4488"}


def check_vtable_offsets(kext_bin: pathlib.Path) -> None:
    nm_out = subprocess.check_output(["/usr/bin/nm", "-arch", "x86_64", str(kext_bin)], text=True)
    syms: dict[str, int] = {}
    addr_to_sym: dict[int, str] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] != "U":
            try:
                va = int(parts[0], 16)
            except ValueError:
                continue
            syms[parts[2]] = va
            addr_to_sym[va] = parts[2]

    vt_sym = "__ZTV15T2WLANHashstore"
    if vt_sym not in syms:
        raise SystemExit(f"Missing {vt_sym} in {kext_bin}")
    vt_va = syms[vt_sym]

    data = _extract_x86_64_slice(kext_bin.read_bytes())
    ncmds = struct.unpack("<I", data[16:20])[0]
    segs: list[tuple[int, int, int]] = []
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[pos : pos + 8])
        if cmd == 0x19:
            _, vmaddr, vmsize, fileoff, _ = struct.unpack("<16sQQQQ", data[pos + 8 : pos + 56])
            segs.append((vmaddr, vmsize, fileoff))
        pos += cmdsize

    def vm2off(va: int) -> int:
        for vm, vs, fo in segs:
            if vm <= va < vm + vs:
                return fo + (va - vm)
        raise SystemExit(f"Virtual address {hex(va)} not mapped")

    load_target = struct.unpack("<Q", data[vm2off(vt_va + 0x860) : vm2off(vt_va + 0x860) + 8])[0]
    verify_target = struct.unpack("<Q", data[vm2off(vt_va + 0x868) : vm2off(vt_va + 0x868) + 8])[0]
    load_sym = addr_to_sym.get(load_target, hex(load_target))
    verify_sym = addr_to_sym.get(verify_target, hex(verify_target))

    expected_load = "__ZN15T2WLANHashstore16requestImageLoadEP12OSDictionaryj"
    expected_verify = "__ZN15T2WLANHashstore18requestImageVerifyEP12OSDictionaryj"
    if load_sym != expected_load:
        raise SystemExit(f"vtable+0x860 mismatch: got {load_sym}, expected {expected_load}")
    if verify_sym != expected_verify:
        raise SystemExit(f"vtable+0x868 mismatch: got {verify_sym}, expected {expected_verify}")
    print(f"  [OK] vtable+0x860 = {load_sym}")
    print(f"  [OK] vtable+0x868 = {verify_sym}")


def check_stack_protector(kext_bin: pathlib.Path) -> None:
    nm_out = subprocess.check_output(["/usr/bin/nm", "-u", "-arch", "x86_64", str(kext_bin)], text=True)
    undefs = {line.strip() for line in nm_out.splitlines() if line.strip()}
    missing = [sym for sym in ("___stack_chk_fail", "___stack_chk_guard") if sym not in undefs]
    if missing:
        raise SystemExit(f"Missing stack protector symbols in {kext_bin}: {missing}")
    print("  [OK] Stack protector symbols present (___stack_chk_fail, ___stack_chk_guard)")


def check_imports_against_ioimageloader(kext_bin: pathlib.Path, iol_bin: pathlib.Path) -> None:
    hs_nm = subprocess.check_output(["/usr/bin/nm", "-u", "-arch", "x86_64", str(kext_bin)], text=True)
    needed_iol = sorted({l.strip() for l in hs_nm.splitlines() if "IOImageLoader" in l})
    if not needed_iol:
        raise SystemExit("Expected IOImageLoader imports in T2WLANHashstore")

    iol_nm = subprocess.check_output(["/usr/bin/nm", "-g", "-arch", "x86_64", str(iol_bin)], text=True)
    exported_iol = {
        parts[2]
        for line in iol_nm.splitlines()
        for parts in [line.split()]
        if len(parts) >= 3 and parts[1] in ("T", "S", "D")
    }

    missing = [s for s in needed_iol if s not in exported_iol]
    if missing:
        raise SystemExit(f"Unresolved IOImageLoader symbols: {missing}")
    print(f"  [OK] All {len(needed_iol)} IOImageLoader imports resolved in {iol_bin.name}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hashstore-kext", type=pathlib.Path, required=True)
    ap.add_argument("--injector-kext", type=pathlib.Path, required=True)
    ap.add_argument("--ioimageloader-bin", type=pathlib.Path, required=False)
    args = ap.parse_args()

    check_plists(
        args.hashstore_kext / "Contents/Info.plist",
        args.injector_kext / "Contents/Info.plist",
    )
    print("  [OK] Info.plist validation passed for T2WLANHashstore and T2WLANInjector")

    hs_bin = args.hashstore_kext / "Contents/MacOS/T2WLANHashstore"
    check_vtable_offsets(hs_bin)
    check_stack_protector(hs_bin)

    if args.ioimageloader_bin and args.ioimageloader_bin.exists():
        check_imports_against_ioimageloader(hs_bin, args.ioimageloader_bin)
    else:
        print("  [SKIP] Live IOImageLoader.kext binary not supplied; skipped import resolution check")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
