#!/usr/bin/env python3
"""Verify built T2TahoeFixup Release/Debug kext bundles, zips, and checksums."""

import argparse
import hashlib
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

BUNDLE_ID = "org.t2tahoefixup.T2TahoeFixup"
BOARD_ID_RE = re.compile(r"^Mac-[0-9A-F]{16}$")
BRIDGE_RE = re.compile(r"^j\d{3}[a-z]*ap$")

NATIVE_TAHOE_BOARD_IDS = {
    "Mac-E1008331FDC96864",  # MacBookPro16,1
    "Mac-5F9802EFE386AA28",  # MacBookPro16,2
    "Mac-A61BADE1FDAD7B05",  # MacBookPro16,4
    "Mac-CFF7D910A743CAAF",  # iMac20,1
    "Mac-AF89B6D9451A490B",  # iMac20,2
    "Mac-27AD2F918AE68F61",  # MacPro7,1
}

REQUIRED_KPI_LIBS = {
    "as.vit9696.Lilu",
    "com.apple.kpi.bsd",
    "com.apple.kpi.iokit",
    "com.apple.kpi.libkern",
    "com.apple.kpi.mach",
    "com.apple.kpi.unsupported",
}

BOOT_ARGS = [
    "-t2tahoefixupoff",
    "-t2off",
    "-t2tahoefixupdbg",
    "-t2dbg",
    "-t2tahoefixupbeta",
    "-t2beta",
    "-t2tahoeforce",
    "-t2tahoedormant",
    "-t2acmfallback",
    "-t2noacmfix",
    "-t2spoofboard",
    "-t2noapboardfix",
    "-t2novfs",
    "-t2nobtcoexfix",
    "-liludbgall",
    "t2tahoe-bridge",
    "t2tahoe-board",
]

# Legacy bypass / deprecated hook strings that must never reappear in the kext.
# AppleImage4::_img4_firmware_execute is observed read-only for thread-scoped
# down-level Cryptex BORD evaluation, without bypassing image4_trust validation.
FORBIDDEN_STRINGS = [
    b"image4_trust",
    b"_vnode_lookupat",
    b"_vnode_lookup\0",
    b"_cs_validate_page",
    b"-t2cspage",
]

# Allowed undefined kernel/Lilu/IOKit/libkern symbol prefixes and exact names.
ALLOWED_UNDEF_PREFIXES = (
    "__ZN6OSData",
    "__ZN8OSObject",
    "__ZN8OSString",
    "__ZN8OSSymbol",
    "__ZN9IOService",
    "__ZN11OSMetaClass",
    "__ZN15OSMetaClassBase",
    "__ZN15IORegistryEntry",
    "__ZN18IORegistryIterator",
    "__ZN7LiluAPI",
    "__ZN8MachInfo",
    "__ZN13KernelPatcher",
    "__ZNK8OSObject",
    "__ZNK9IOService",
    "__ZNK11OSMetaClass",
    "__ZNK15OSMetaClassBase",
    "__ZNK15IORegistryEntry",
    "__ZTV9IOService",
    "__Z6strstr",
)

ALLOWED_UNDEF_EXACT = {
    "_IOFree",
    "_IOLockAlloc",
    "_IOLockLock",
    "_IOLockUnlock",
    "_IOMalloc",
    "_PE_parse_boot_argn",
    "___bzero",
    "___memcpy_chk",
    "___stack_chk_fail",
    "___stack_chk_guard",
    "___strlcpy_chk",
    "_copyinstr",
    "_copystr",
    "_current_thread",
    "_gIODTPlane",
    "_gIOPublishNotification",
    "_gIOServicePlane",
    "_kern_os_free",
    "_lilu",
    "_lilu_os_log",
    "__ZN4Page7deleterEPS_",
    "__ZdlPv",
    "_memcmp",
    "_memcpy",
    "_memset",
    "_proc_name",
    "_proc_pid",
    "_proc_selfname",
    "_strcmp",
    "_strlcpy",
    "_strlen",
    "_strncmp",
    "_strnlen",
    "_version_major",
    "_vfs_context_current",
    "_vfs_context_proc",
    "_vfs_context_ucred",
    "_vfs_flags",
    "_vn_getpath",
    "_vn_rdwr",
    "_vnode_close",
    "_vnode_getattr",
    "_vnode_mount",
    "_vnode_open",
    "_vnode_setattr",
    "_vnode_vtype",
}


def read_makefile_version(makefile_path: Path) -> str:
    for line in makefile_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^VERSION\s*:=\s*(\S+)\s*$", line)
        if m:
            return m.group(1)
    raise RuntimeError(f"Could not find VERSION in {makefile_path}")


def read_manifest_dropped_models(manifest_cpp: Path) -> list[str]:
    text = manifest_cpp.read_text(encoding="utf-8")
    m = re.search(
        r"kDroppedT2Identities\[kDroppedIdentityCount\]\s*=\s*\{(.*?)\};",
        text,
        re.DOTALL,
    )
    if not m:
        raise RuntimeError(f"Could not parse kDroppedT2Identities from {manifest_cpp}")
    return re.findall(r'\{\s*"(j\d{3}[a-z]*ap)"\s*,', m.group(1))


def parse_macho(data: bytes) -> tuple[list[tuple[int, int, int]], dict[str, int], list[int]]:
    magic, cputype, _, filetype, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", data, 0)
    if magic != 0xFEEDFACF:
        raise AssertionError(f"Unexpected Mach-O magic: {magic:#x}")
    if cputype != 0x01000007 or filetype != 11:
        raise AssertionError(f"Expected x86_64 MH_KEXT_BUNDLE, got cputype={cputype:#x} filetype={filetype}")

    segs: list[tuple[int, int, int]] = []
    cmds: list[int] = []
    symtab = None
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        cmds.append(cmd)
        if cmd == 0x19:  # LC_SEGMENT_64
            vmaddr, _, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            segs.append((vmaddr, fileoff, filesize))
        elif cmd == 0x2:  # LC_SYMTAB
            symtab = struct.unpack_from("<IIII", data, off + 8)
        off += size

    if symtab is None:
        raise AssertionError("Missing LC_SYMTAB")

    def cstr(pos: int) -> str:
        return data[pos : data.index(b"\0", pos)].decode("latin1")

    syms: dict[str, int] = {}
    symoff, nsyms, stroff, _ = symtab
    for i in range(nsyms):
        strx, _, _, _, val = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
        syms[cstr(stroff + strx)] = val
    return segs, syms, cmds


def vm_to_file_offset(segs: list[tuple[int, int, int]], vm: int) -> int:
    for s_vm, f_off, f_sz in segs:
        if s_vm <= vm < s_vm + f_sz:
            return f_off + vm - s_vm
    raise AssertionError(f"Address {vm:#x} outside segments")


def read_ptr_array(data: bytes, segs: list[tuple[int, int, int]], syms: dict[str, int], sym_name: str) -> list[str]:
    if sym_name not in syms:
        raise AssertionError(f"Missing symbol {sym_name}")

    def cstr(pos: int) -> str:
        return data[pos : data.index(b"\0", pos)].decode("latin1")

    pos = vm_to_file_offset(segs, syms[sym_name])
    out: list[str] = []
    while True:
        ptr = struct.unpack_from("<Q", data, pos)[0]
        if ptr == 0:
            break
        out.append(cstr(vm_to_file_offset(segs, ptr)))
        pos += 8
    return out


def read_kmod_info(data: bytes, segs: list[tuple[int, int, int]], syms: dict[str, int]) -> tuple[int, str, str]:
    if "_kmod_info" not in syms:
        raise AssertionError("Missing symbol _kmod_info")
    pos = vm_to_file_offset(segs, syms["_kmod_info"])
    # struct kmod_info (#pragma pack(4), x86_64): next(8), info_version(4), id(4), name[64], version[64]
    _, info_version, _ = struct.unpack_from("<QiI", data, pos)
    raw_name = data[pos + 16 : pos + 80]
    raw_ver = data[pos + 80 : pos + 144]
    name = raw_name.split(b"\0", 1)[0].decode("latin1")
    ver = raw_ver.split(b"\0", 1)[0].decode("latin1")
    return info_version, name, ver


def check_undefined_symbols(bin_path: Path) -> int:
    proc = subprocess.run(["nm", "-u", str(bin_path)], capture_output=True, text=True, check=True)
    undefs = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    for req in ("___stack_chk_fail", "___stack_chk_guard"):
        if req not in undefs:
            raise AssertionError(f"{bin_path}: missing stack protector symbol {req}")

    unexpected = [
        sym
        for sym in undefs
        if sym not in ALLOWED_UNDEF_EXACT and not sym.startswith(ALLOWED_UNDEF_PREFIXES)
    ]
    if unexpected:
        raise AssertionError(f"{bin_path}: unexpected undefined kernel symbols: {unexpected}")
    return len(undefs)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(
    repo_root: Path,
    summary_path: Path | None,
    extra_assets: list[Path] | None = None,
    build_version: str | None = None,
    build_tag: str | None = None,
    archive_tag: str = "",
) -> None:
    base_version = read_makefile_version(repo_root / "Makefile")
    version = build_version or base_version
    tag = build_tag or "local"
    archive_stem = f"T2TahoeFixup-{version}-{archive_tag}" if archive_tag else f"T2TahoeFixup-{version}"
    manifest_models = read_manifest_dropped_models(repo_root / "src" / "t2_manifest.cpp")
    if len(manifest_models) != 10 or len(set(manifest_models)) != 10:
        raise AssertionError(f"Unexpected dropped models in t2_manifest.cpp: {manifest_models}")

    for rel_plist in (
        Path("Info.plist"),
        Path("wifi/T2WLANHashstore/Info.plist"),
        Path("wifi/T2WLANInjector.kext/Contents/Info.plist"),
    ):
        tracked_plist = plistlib.loads((repo_root / rel_plist).read_bytes())
        if (
            tracked_plist["CFBundleVersion"] != base_version
            or tracked_plist["CFBundleShortVersionString"] != base_version
        ):
            raise AssertionError(
                f"{rel_plist} version mismatch: CFBundleVersion={tracked_plist['CFBundleVersion']}, "
                f"CFBundleShortVersionString={tracked_plist['CFBundleShortVersionString']}, Makefile={base_version}"
            )

    iokit = None
    parsed_build = None
    if sys.platform == "darwin":
        import ctypes

        iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
        iokit.OSKextParseVersionString.argtypes = [ctypes.c_char_p]
        iokit.OSKextParseVersionString.restype = ctypes.c_int64
        parsed_build = iokit.OSKextParseVersionString(version.encode("ascii"))
        if parsed_build == -1:
            raise AssertionError(f"OSKextParseVersionString rejected {version!r}")

    has_plutil = shutil.which("plutil") is not None
    has_otool = shutil.which("otool") is not None
    has_nm = shutil.which("nm") is not None

    checksum_lines: list[str] = []
    summary_rows: list[tuple[str, str, int, int, str]] = []

    for cfg in ("Release", "Debug"):
        kext_dir = repo_root / "build" / cfg / "T2TahoeFixup.kext"
        plist_path = kext_dir / "Contents" / "Info.plist"
        bin_path = kext_dir / "Contents" / "MacOS" / "T2TahoeFixup"
        zip_path = repo_root / "build" / f"{archive_stem}-{cfg}.zip"

        if not zip_path.is_file():
            raise AssertionError(f"Missing archive {zip_path}")

        if has_plutil:
            subprocess.run(["plutil", "-lint", str(plist_path)], check=True)
        if has_otool:
            otool_l = subprocess.run(["otool", "-l", str(bin_path)], capture_output=True, text=True, check=True)
            if "LC_DYLD_CHAINED_FIXUPS" in otool_l.stdout:
                raise AssertionError(f"{bin_path}: contains LC_DYLD_CHAINED_FIXUPS")

        undef_count = check_undefined_symbols(bin_path) if has_nm else -1

        with zipfile.ZipFile(zip_path) as zf:
            info = plistlib.loads(zf.read("T2TahoeFixup.kext/Contents/Info.plist"))
            binary = zf.read("T2TahoeFixup.kext/Contents/MacOS/T2TahoeFixup")

        if info["CFBundleIdentifier"] != BUNDLE_ID:
            raise AssertionError(f"{cfg}: CFBundleIdentifier={info['CFBundleIdentifier']}")
        if info["CFBundleVersion"] != version:
            raise AssertionError(f"{cfg}: CFBundleVersion={info['CFBundleVersion']} != {version}")
        if info["CFBundleShortVersionString"] != version:
            raise AssertionError(f"{cfg}: CFBundleShortVersionString={info['CFBundleShortVersionString']} != {version}")
        if info.get("T2TahoeFixupBuild") != tag:
            raise AssertionError(f"{cfg}: T2TahoeFixupBuild={info.get('T2TahoeFixupBuild')!r} != {tag!r}")
        if iokit is not None and parsed_build is not None:
            compat = iokit.OSKextParseVersionString(info["OSBundleCompatibleVersion"].encode("ascii"))
            if parsed_build < compat:
                raise AssertionError(f"{cfg}: {version} < OSBundleCompatibleVersion {info['OSBundleCompatibleVersion']}")

        libs = set(info.get("OSBundleLibraries", {}).keys())
        missing_libs = REQUIRED_KPI_LIBS - libs
        if missing_libs:
            raise AssertionError(f"{cfg}: missing OSBundleLibraries {sorted(missing_libs)}")

        segs, syms, cmds = parse_macho(binary)
        if 0x80000034 in cmds:  # LC_DYLD_CHAINED_FIXUPS
            raise AssertionError(f"{cfg}: LC_DYLD_CHAINED_FIXUPS present in zip binary")

        kmod_ver_struct, kmod_name, kmod_ver = read_kmod_info(binary, segs, syms)
        if kmod_ver_struct != 1 or kmod_name != BUNDLE_ID or kmod_ver != version:
            raise AssertionError(
                f"{cfg}: _kmod_info mismatch: info_version={kmod_ver_struct}, name={kmod_name!r}, version={kmod_ver!r}"
            )

        ids = read_ptr_array(binary, segs, syms, "_kDroppedBoardIds")
        models = read_ptr_array(binary, segs, syms, "_kDroppedBoardModels")

        if len(ids) != 10 or len(set(ids)) != 10 or not all(BOARD_ID_RE.match(x) for x in ids):
            raise AssertionError(f"{cfg}: invalid _kDroppedBoardIds: {ids}")
        overlap = set(ids) & NATIVE_TAHOE_BOARD_IDS
        if overlap:
            raise AssertionError(f"{cfg}: native Tahoe board IDs in _kDroppedBoardIds: {sorted(overlap)}")

        if len(models) != 10 or len(set(models)) != 10 or not all(BRIDGE_RE.match(x) for x in models):
            raise AssertionError(f"{cfg}: invalid _kDroppedBoardModels: {models}")
        if set(models) != set(manifest_models):
            raise AssertionError(
                f"{cfg}: _kDroppedBoardModels ({sorted(models)}) != kDroppedT2Identities ({sorted(manifest_models)})"
            )

        for arg in BOOT_ARGS:
            needle = b"\0" + arg.encode() + b"\0"
            if needle not in binary:
                raise AssertionError(f"{cfg}: missing boot-arg {arg}")

        if tag.encode("ascii") not in binary:
            raise AssertionError(f"{cfg}: missing build tag {tag!r} in binary")

        for forbidden in FORBIDDEN_STRINGS:
            if forbidden in binary:
                raise AssertionError(f"{cfg}: forbidden string {forbidden!r} found in binary")

        digest = sha256_file(zip_path)
        checksum_lines.append(f"{digest}  {zip_path.name}")
        summary_rows.append((cfg, zip_path.name, len(binary), undef_count, digest))
        print(
            f"{cfg}: verified OK (version={version}, {len(ids)} board IDs, {len(models)} bridge models, "
            f"{undef_count} undef symbols, sha256={digest[:12]}...)"
        )

    for extra in extra_assets or []:
        extra_path = extra if extra.is_absolute() else (repo_root / extra)
        if not extra_path.is_file():
            raise AssertionError(f"Missing extra asset {extra_path}")
        digest = sha256_file(extra_path)
        checksum_lines.append(f"{digest}  {extra_path.name}")
        print(f"Extra asset: {extra_path.name} (sha256={digest[:12]}...)")

    checksums_path = repo_root / "build" / "SHA256SUMS.txt"
    checksums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    print(f"Wrote {checksums_path}")

    if summary_path is not None:
        lines = [
            f"## T2TahoeFixup `{version}` Verification",
            "",
            "| Config | Archive | Mach-O Size | Undef Symbols | SHA-256 |",
            "| --- | --- | ---: | ---: | --- |",
        ]
        for cfg, name, bin_size, undef_count, digest in summary_rows:
            undef_cell = str(undef_count) if undef_count >= 0 else "n/a"
            lines.append(f"| {cfg} | `{name}` | {bin_size:,} B | {undef_cell} | `{digest}` |")
        lines.append("")
        lines.append(
            f"Verified 10 dropped board IDs (disjoint from 6 native Tahoe boards), "
            f"10 bridge models (synced with `src/t2_manifest.cpp`), {len(BOOT_ARGS)} boot-args, "
            f"stack protector symbols, and no chained fixups or Image4 hooks."
        )
        lines.append("")
        with summary_path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify built T2TahoeFixup kext artifacts.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--summary", type=Path, default=None)
    parser.add_argument("--extra-asset", type=Path, action="append", default=[])
    parser.add_argument("--build-version", default=None)
    parser.add_argument("--build-tag", default=None)
    parser.add_argument("--archive-tag", default="")
    args = parser.parse_args()
    verify(args.root, args.summary, args.extra_asset, args.build_version, args.build_tag, args.archive_tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
