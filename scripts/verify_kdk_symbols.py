#!/usr/bin/env python3
"""verify_kdk_symbols.py: verify all T2TahoeFixup hooked symbols and IOImageLoader ABI against a macOS KDK.

Automatically extracts every KernelPatcher::RouteRequest(), patcher.solveSymbol(), and
routeWlanSymbol() symbol from src/*.cpp, verifies each symbol exists in the x86_64 slice
of its matching KDK kernel/kext Mach-O binary, and verifies IOImageLoaderHashstore's
requestImageLoad (+0x860) and requestImageVerify (+0x868) vtable slots directly in the
KDK's IOImageLoader.kext. Optionally runs wifi/scripts/verify_hashstore_abi.py when built
Wi-Fi kexts are present.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import struct
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

KDK_BINARY_MAP = {
    "kernel": "System/Library/Kernels/kernel",
    "AppleEFINVRAM": "System/Library/Extensions/AppleEFIRuntime.kext/Contents/PlugIns/AppleEFINVRAM.kext/Contents/MacOS/AppleEFINVRAM",
    "AppleCredentialManager": "System/Library/Extensions/AppleCredentialManager.kext/Contents/MacOS/AppleCredentialManager",
    "AppleBCMWLANCoreMac": "System/Library/Extensions/AppleBCMWLANCoreMac.kext/Contents/MacOS/AppleBCMWLANCoreMac",
    "AppleImage4": "System/Library/Extensions/AppleImage4.kext/Contents/MacOS/AppleImage4",
    "IOImageLoader": "System/Library/Extensions/IOImageLoader.kext/Contents/MacOS/IOImageLoader",
}

EXPECTED_IOL_VTABLE = {
    0x860: "__ZN22IOImageLoaderDatastore16requestImageLoadEP12OSDictionaryj",
    0x868: "__ZN22IOImageLoaderDatastore18requestImageVerifyEP12OSDictionaryj",
}


def _strip_comments(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i : end + 1])
            i = end + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def classify_symbol_target(symbol: str) -> str:
    if "AppleEFINVRAM" in symbol:
        return "AppleEFINVRAM"
    if "AppleCredentialManager" in symbol or "ACMKernelUtils" in symbol:
        return "AppleCredentialManager"
    if "AppleBCMWLAN" in symbol:
        return "AppleBCMWLANCoreMac"
    if symbol.startswith(("_img4_", "__img4_")):
        return "AppleImage4"
    return "kernel"


def extract_hooked_symbols(src_dir: pathlib.Path) -> dict[str, list[str]]:
    by_target: dict[str, set[str]] = {}
    patterns = (
        re.compile(r'RouteRequest\s+\w+\s*\(\s*"([^"]+)"'),
        re.compile(r'solveSymbol\s*\([^,]+,\s*"([^"]+)"\s*\)'),
        re.compile(r'routeWlanSymbol\s*\([^,]+,[^,]+,[^,]+,[^,]+,\s*"([^"]+)"'),
    )
    for path in sorted(src_dir.glob("*.cpp")):
        clean = _strip_comments(path.read_text(encoding="utf-8"))
        for pat in patterns:
            for sym in pat.findall(clean):
                by_target.setdefault(classify_symbol_target(sym), set()).add(sym)
    return {target: sorted(syms) for target, syms in sorted(by_target.items())}


def _read_defined_symbols(bin_path: pathlib.Path) -> tuple[dict[str, int], dict[int, str]]:
    out = subprocess.check_output(["/usr/bin/nm", "-arch", "x86_64", str(bin_path)], text=True)
    syms: dict[str, int] = {}
    addr_to_sym: dict[int, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] != "U":
            try:
                va = int(parts[0], 16)
            except ValueError:
                continue
            syms[parts[2]] = va
            addr_to_sym[va] = parts[2]
    return syms, addr_to_sym


def _extract_x86_64_slice(raw: bytes) -> bytes:
    if len(raw) >= 8 and struct.unpack(">I", raw[:4])[0] == 0xCAFEBABE:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for i in range(nfat):
            cputype, _, off, size, _ = struct.unpack(">IIIII", raw[8 + i * 20 : 28 + i * 20])
            if cputype == 0x01000007:
                return raw[off : off + size]
        raise RuntimeError("No x86_64 slice in fat Mach-O")
    return raw


def check_ioimageloader_vtable(iol_bin: pathlib.Path) -> list[str]:
    errors: list[str] = []
    syms, addr_to_sym = _read_defined_symbols(iol_bin)
    vt_sym = "__ZTV22IOImageLoaderHashstore"
    if vt_sym not in syms:
        return [f"Missing {vt_sym} in {iol_bin}"]
    vt_va = syms[vt_sym]

    data = _extract_x86_64_slice(iol_bin.read_bytes())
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
        raise RuntimeError(f"Virtual address {hex(va)} not mapped in {iol_bin}")

    for offset, expected_sym in sorted(EXPECTED_IOL_VTABLE.items()):
        target_va = struct.unpack("<Q", data[vm2off(vt_va + offset) : vm2off(vt_va + offset) + 8])[0]
        actual_sym = addr_to_sym.get(target_va, hex(target_va))
        if actual_sym != expected_sym:
            errors.append(f"{vt_sym}+{hex(offset)} shifted: got {actual_sym}, expected {expected_sym}")
        else:
            print(f"  [OK] {vt_sym}+{hex(offset)} = {actual_sym}")
    return errors


def discover_latest_kdk() -> pathlib.Path | None:
    kdk_root = pathlib.Path("/Library/Developer/KDKs")
    if not kdk_root.is_dir():
        return None
    kdks = sorted(p for p in kdk_root.glob("KDK_*.kdk") if p.is_dir())
    return kdks[-1] if kdks else None


def verify_against_kdk(src_dir: pathlib.Path, kdk: pathlib.Path) -> list[str]:
    errors: list[str] = []
    by_target = extract_hooked_symbols(src_dir)
    if not by_target:
        return [f"No hooked symbols extracted from {src_dir}"]

    for target, expected_syms in by_target.items():
        rel = KDK_BINARY_MAP.get(target)
        if not rel:
            errors.append(f"Unknown KDK target mapping for {target}")
            continue
        bin_path = kdk / rel
        if not bin_path.is_file():
            errors.append(f"Missing KDK binary for {target}: {bin_path}")
            continue
        syms, _ = _read_defined_symbols(bin_path)
        missing = [s for s in expected_syms if s not in syms]
        if missing:
            for sym in missing:
                errors.append(f"{target}: missing symbol {sym}")
        else:
            print(f"  [OK] {target}: {len(expected_syms)}/{len(expected_syms)} hooked symbols resolved")

    iol_bin = kdk / KDK_BINARY_MAP["IOImageLoader"]
    if iol_bin.is_file():
        errors.extend(check_ioimageloader_vtable(iol_bin))
    else:
        errors.append(f"Missing IOImageLoader KDK binary: {iol_bin}")

    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kdk", type=pathlib.Path, help="Path to KDK_*.kdk (defaults to newest under /Library/Developer/KDKs)")
    ap.add_argument("--src", type=pathlib.Path, default=REPO_ROOT / "src", help="Path to T2TahoeFixup src/ directory")
    ap.add_argument("--hashstore-kext", type=pathlib.Path, help="Optional built T2WLANHashstore.kext for import check")
    ap.add_argument("--injector-kext", type=pathlib.Path, help="Optional built T2WLANInjector.kext for plist check")
    args = ap.parse_args()

    kdk = args.kdk or discover_latest_kdk()
    if not kdk or not kdk.is_dir():
        print("No KDK found under /Library/Developer/KDKs (pass --kdk PATH)", file=sys.stderr)
        return 2

    print(f"Verifying {args.src} against {kdk.name}:")
    errors = verify_against_kdk(args.src.resolve(), kdk.resolve())

    if args.hashstore_kext and args.injector_kext and args.hashstore_kext.exists() and args.injector_kext.exists():
        abi_script = REPO_ROOT / "wifi" / "scripts" / "verify_hashstore_abi.py"
        iol_bin = kdk / KDK_BINARY_MAP["IOImageLoader"]
        proc = subprocess.run(
            [
                sys.executable,
                str(abi_script),
                "--hashstore-kext", str(args.hashstore_kext),
                "--injector-kext", str(args.injector_kext),
                "--ioimageloader-bin", str(iol_bin),
            ],
            text=True,
        )
        if proc.returncode != 0:
            errors.append("verify_hashstore_abi.py failed")

    if errors:
        for err in errors:
            print(f"  [FAIL] {err}", file=sys.stderr)
        return 1

    print("All KDK symbol and ABI checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
