#!/usr/bin/env python3
"""Generate IOImageLoaderHashstore C++ tables and JSON digest manifests.

Scans local macOS firmware directories (e.g. C-4355__s-* and C-4377__s-*)
without redistributing proprietary Apple firmware binaries. Supports:
  - emitting wifi/T2WLANHashstore/hashstore_table.inc
  - exporting/importing pure SHA-256 JSON manifests
  - verifying generated entries bit-for-bit against an Apple stock Hashstore kext
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys
from dataclasses import dataclass


MAX_HASHSTORE_SETS = 4


@dataclass(frozen=True)
class FirmwareEntry:
    relpath: str
    digest: bytes   # SHA-256(relpath.encode("utf-8"))
    sha256: bytes   # SHA-256(file contents)
    size: int       # uncompressed file size in bytes


def _is_relative_to(path: pathlib.Path, root: pathlib.Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def scan_firmware_dirs(
    firmware_dirs: list[pathlib.Path],
    prefixes: list[str],
) -> list[FirmwareEntry]:
    """Collect regular files and in-tree symlinks under matching chip directories."""
    entries: list[FirmwareEntry] = []

    for root in firmware_dirs:
        resolved_root = root.resolve(strict=True)
        if not resolved_root.is_dir():
            raise SystemExit(f"Not a directory: {root}")

        for child in sorted(resolved_root.iterdir()):
            if not child.is_dir() or child.is_symlink():
                continue
            if not any(child.name.startswith(p) for p in prefixes):
                continue

            for item in sorted(child.rglob("*")):
                if item.is_dir() and not item.is_symlink():
                    continue

                if item.is_symlink():
                    target = item.resolve(strict=True)
                    if not _is_relative_to(target, resolved_root):
                        raise SystemExit(
                            f"Refusing symlink escaping firmware root: {item} -> {target}"
                        )
                    if not target.is_file():
                        continue
                    content_path = target
                elif item.is_file():
                    content_path = item
                else:
                    continue

                relpath = item.relative_to(resolved_root).as_posix()
                raw = content_path.read_bytes()
                entries.append(
                    FirmwareEntry(
                        relpath=relpath,
                        digest=hashlib.sha256(relpath.encode("utf-8")).digest(),
                        sha256=hashlib.sha256(raw).digest(),
                        size=len(raw),
                    )
                )

    return entries


def pack_hashstore_sets(
    entries: list[FirmwareEntry],
    max_sets: int = MAX_HASHSTORE_SETS,
) -> list[list[FirmwareEntry]]:
    """Partition entries into non-overlapping relpath sets for IOImageLoader.

    IOImageLoaderDatastoreHelper::getImageInformationWithDIGEST stops at the
    first matching relpath digest in an index, so conflicting (sha256, size)
    variants for the same relpath must live in distinct IOImageLoaderHashstore
    instances. Identical (relpath, sha256, size) entries deduplicate cleanly.
    """
    variants_by_relpath: dict[str, list[FirmwareEntry]] = {}
    for entry in entries:
        variants = variants_by_relpath.setdefault(entry.relpath, [])
        if any(v.sha256 == entry.sha256 and v.size == entry.size for v in variants):
            continue
        variants.append(entry)
        if len(variants) > max_sets:
            raise SystemExit(
                f"Too many conflicting variants ({len(variants)}) for {entry.relpath}; "
                f"maximum supported hashstore sets is {max_sets}"
            )

    if not variants_by_relpath:
        return []

    num_sets = max(len(v) for v in variants_by_relpath.values())
    sets: list[list[FirmwareEntry]] = [[] for _ in range(num_sets)]
    for relpath in sorted(variants_by_relpath):
        for set_idx, entry in enumerate(variants_by_relpath[relpath]):
            sets[set_idx].append(entry)
    return sets


def load_json_manifest(path: pathlib.Path) -> list[FirmwareEntry]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise SystemExit(f"Invalid manifest JSON: {path}")

    entries: list[FirmwareEntry] = []
    seen: set[str] = set()
    for row in payload["entries"]:
        relpath = row["relpath"]
        if not isinstance(relpath, str) or not relpath or relpath.startswith("/") or ".." in relpath.split("/"):
            raise SystemExit(f"Invalid relpath in manifest: {relpath!r}")
        if relpath in seen:
            raise SystemExit(f"Duplicate relpath in manifest: {relpath}")
        seen.add(relpath)

        sha256 = bytes.fromhex(row["sha256"])
        if len(sha256) != 32:
            raise SystemExit(f"Invalid sha256 length for {relpath}")
        size = int(row["size"])
        if size <= 0 or size > 0xFFFFFFFF:
            raise SystemExit(f"Invalid size {size} for {relpath}")

        digest = hashlib.sha256(relpath.encode("utf-8")).digest()
        if "digest" in row:
            expected_digest = bytes.fromhex(row["digest"])
            if expected_digest != digest:
                raise SystemExit(f"Digest mismatch for {relpath}")

        entries.append(FirmwareEntry(relpath=relpath, digest=digest, sha256=sha256, size=size))

    return sorted(entries, key=lambda e: e.relpath)


def write_json_manifest(entries: list[FirmwareEntry], path: pathlib.Path) -> None:
    data = {
        "schema": "t2-wlan-hashstore-v1",
        "count": len(entries),
        "entries": [
            {
                "relpath": e.relpath,
                "digest": e.digest.hex(),
                "sha256": e.sha256.hex(),
                "size": e.size,
            }
            for e in entries
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _fmt_bytes(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def write_cpp_table(sets: list[list[FirmwareEntry]], path: pathlib.Path) -> None:
    non_empty_sets = [s for s in sets if s]
    if len(non_empty_sets) > MAX_HASHSTORE_SETS:
        raise SystemExit(
            f"Too many hashstore sets ({len(non_empty_sets)}); "
            f"maximum supported is {MAX_HASHSTORE_SETS}"
        )
    for set_idx, s in enumerate(non_empty_sets):
        relpaths = [e.relpath for e in s]
        if len(relpaths) != len(set(relpaths)):
            raise SystemExit(f"Duplicate relpath inside hashstore set {set_idx}")

    lines: list[str] = [
        "// Auto-generated by wifi/scripts/generate_hashstore_table.py.",
        "// Contains only SHA-256 digests and byte lengths (no firmware binaries).",
        "",
    ]

    if not non_empty_sets:
        lines.extend([
            "static constexpr uint64_t kT2WLANHashstoreSetCount = 0ULL;",
            "static const IOImageLoaderDatastoreIndex_s *const kT2WLANHashstoreIndices = nullptr;",
            "",
        ])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines), encoding="utf-8")
        return

    # Deduplicate ImageRecord_s by (sha256, size) and DIGEST_s by relpath across all sets.
    unique_images: dict[tuple[bytes, int], int] = {}
    ordered_images: list[tuple[bytes, int]] = []
    unique_digests: dict[str, int] = {}
    ordered_digests: list[tuple[str, bytes]] = []
    flat_records: list[FirmwareEntry] = []
    set_slices: list[tuple[int, int]] = []

    for s in non_empty_sets:
        start = len(flat_records)
        for e in s:
            img_key = (e.sha256, e.size)
            if img_key not in unique_images:
                unique_images[img_key] = len(ordered_images)
                ordered_images.append(img_key)
            if e.relpath not in unique_digests:
                unique_digests[e.relpath] = len(ordered_digests)
                ordered_digests.append((e.relpath, e.digest))
            flat_records.append(e)
        set_slices.append((start, len(s)))

    lines.append(f"static const IOImageLoaderDatastoreSHA_s kHashstoreSHAs[{len(ordered_images)}] = {{")
    for sha256, _ in ordered_images:
        lines.append(f"\t{{ 32U, {{ {_fmt_bytes(sha256)} }} }},")
    lines.append("};")
    lines.append("")

    lines.append(f"static const IOImageLoaderDatastoreImageRecord_s kHashstoreImageRecords[{len(ordered_images)}] = {{")
    for idx, (_, size) in enumerate(ordered_images):
        lines.append(f"\t{{ &kHashstoreSHAs[{idx}], 0U, {size}U, &kEmptyHashstoreImage }},")
    lines.append("};")
    lines.append("")

    lines.append(f"static const IOImageLoaderDatastoreDIGEST_s kHashstoreDigests[{len(ordered_digests)}] = {{")
    for relpath, digest in ordered_digests:
        lines.append(f"\t{{ 32U, {{ {_fmt_bytes(digest)} }} }}, // {relpath}")
    lines.append("};")
    lines.append("")

    lines.append(f"static const IOImageLoaderDatastoreIndexRecord_s kHashstoreIndexRecords[{len(flat_records)}] = {{")
    for e in flat_records:
        dig_idx = unique_digests[e.relpath]
        img_idx = unique_images[(e.sha256, e.size)]
        lines.append(f"\t{{ &kHashstoreDigests[{dig_idx}], &kHashstoreImageRecords[{img_idx}] }},")
    lines.append("};")
    lines.append("")

    lines.append(f"static const IOImageLoaderDatastoreIndexRecord_s *const kT2WLANHashstoreRecordPtrs[{len(flat_records)}] = {{")
    for idx in range(len(flat_records)):
        lines.append(f"\t&kHashstoreIndexRecords[{idx}],")
    lines.append("};")
    lines.append("")

    lines.append(f"static const IOImageLoaderDatastoreIndex_s kT2WLANHashstoreIndexTable[{len(set_slices)}] = {{")
    for start, count in set_slices:
        lines.extend([
            "\t{",
            "\t\tkIOImageLoaderDatastoreVersion,",
            "\t\tkIOImageLoaderDatastoreFlags,",
            "\t\tkIOImageLoaderDatastoreTypeHash,",
            "\t\tkAppleBCMWLANCoreConsumerId,",
            f"\t\t{count}ULL,",
            f"\t\t&kT2WLANHashstoreRecordPtrs[{start}],",
            "\t},",
        ])
    lines.append("};")
    lines.append("")
    lines.append(f"static constexpr uint64_t kT2WLANHashstoreSetCount = {len(set_slices)}ULL;")
    lines.append("static const IOImageLoaderDatastoreIndex_s *const kT2WLANHashstoreIndices = kT2WLANHashstoreIndexTable;")
    lines.append("")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def _extract_x86_64_slice(raw: bytes) -> bytes:
    if len(raw) >= 8 and struct.unpack(">I", raw[:4])[0] == 0xCAFEBABE:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for i in range(nfat):
            cputype, _, off, size, _ = struct.unpack(">IIIII", raw[8 + i * 20 : 28 + i * 20])
            if cputype == 0x01000007:
                return raw[off : off + size]
        raise SystemExit("No x86_64 slice found in fat Mach-O")
    return raw


def parse_apple_hashstore_kext(kext_bin: pathlib.Path) -> set[tuple[bytes, bytes, int]]:
    """Parse (digest, sha256, actualSize) tuples from a stock Apple Hashstore Mach-O."""
    data = _extract_x86_64_slice(kext_bin.read_bytes())
    magic = struct.unpack("<I", data[:4])[0]
    if magic != 0xFEEDFACF:
        raise SystemExit(f"Unsupported Mach-O magic {hex(magic)} in {kext_bin}")

    ncmds = struct.unpack("<I", data[16:20])[0]
    segs: list[tuple[int, int, int]] = []
    symtab_off = nsyms = stroff = 0
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[pos : pos + 8])
        if cmd == 0x19:  # LC_SEGMENT_64
            _, vmaddr, vmsize, fileoff, _ = struct.unpack("<16sQQQQ", data[pos + 8 : pos + 56])
            segs.append((vmaddr, vmsize, fileoff))
        elif cmd == 0x02:  # LC_SYMTAB
            symtab_off, nsyms, stroff, _ = struct.unpack("<IIII", data[pos + 8 : pos + 24])
        pos += cmdsize

    def vm2off(va: int) -> int:
        for vm, vs, fo in segs:
            if vm <= va < vm + vs:
                return fo + (va - vm)
        raise SystemExit(f"Virtual address {hex(va)} outside segments")

    idx_va = None
    for i in range(nsyms):
        n_strx, n_type, _, _, n_value = struct.unpack(
            "<IBBHQ", data[symtab_off + i * 16 : symtab_off + (i + 1) * 16]
        )
        # Skip STAB debug symbols and non-section symbols (require N_SECT).
        if (n_type & 0xE0) != 0 or (n_type & 0x0E) != 0x0E:
            continue
        end = data.index(b"\x00", stroff + n_strx)
        name = data[stroff + n_strx : end].decode("utf-8", errors="replace")
        if "imageresource_index_provider" in name:
            idx_va = n_value
            break

    if idx_va is None:
        raise SystemExit(f"Could not find imageresource_index_provider symbol in {kext_bin}")

    def u64(va: int) -> int:
        o = vm2off(va)
        return struct.unpack("<Q", data[o : o + 8])[0]

    def u32(va: int) -> int:
        o = vm2off(va)
        return struct.unpack("<I", data[o : o + 4])[0]

    count = u64(idx_va + 0x20)
    recs_va = u64(idx_va + 0x28)
    result: set[tuple[bytes, bytes, int]] = set()
    for i in range(count):
        rec_ptr = u64(recs_va + i * 8)
        dig_ptr = u64(rec_ptr + 0x00)
        imgrec_ptr = u64(rec_ptr + 0x08)
        if u32(dig_ptr) != 32:
            raise SystemExit(f"Unexpected digest size at record {i}")
        dig = data[vm2off(dig_ptr) + 4 : vm2off(dig_ptr) + 36]
        sha_ptr = u64(imgrec_ptr + 0x00)
        actual_size = u32(imgrec_ptr + 0x0C)
        if u32(sha_ptr) != 32:
            raise SystemExit(f"Unexpected sha size at record {i}")
        sha = data[vm2off(sha_ptr) + 4 : vm2off(sha_ptr) + 36]
        result.add((dig, sha, actual_size))
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--firmware-dir",
        type=pathlib.Path,
        action="append",
        help="Path to a macOS /usr/share/firmware/wifi directory (repeatable).",
    )
    ap.add_argument(
        "--prefix",
        action="append",
        help="Chip directory prefix to include (repeatable; defaults to C-4355__ and C-4377__).",
    )
    ap.add_argument(
        "--from-json",
        type=pathlib.Path,
        action="append",
        help="Load entries from a JSON digest manifest (repeatable).",
    )
    ap.add_argument("--json-manifest", type=pathlib.Path, help="Write a JSON digest manifest.")
    ap.add_argument("--output", type=pathlib.Path, help="Write C++ hashstore_table.inc file.")
    ap.add_argument(
        "--verify-against-kext",
        type=pathlib.Path,
        help="Verify generated entries cover 100%% of a stock Apple Hashstore Mach-O binary.",
    )
    args = ap.parse_args()

    if not args.firmware_dir and not args.from_json:
        ap.error("Specify at least one of --firmware-dir or --from-json")

    raw_entries: list[FirmwareEntry] = []
    if args.from_json:
        for json_path in args.from_json:
            raw_entries.extend(load_json_manifest(json_path))
    if args.firmware_dir:
        prefixes = args.prefix or ["C-4355__", "C-4377__"]
        raw_entries.extend(scan_firmware_dirs(args.firmware_dir, prefixes))

    sets = pack_hashstore_sets(raw_entries)
    total_records = sum(len(s) for s in sets)
    unique_files = len({(e.sha256, e.size) for s in sets for e in s})
    print(
        f"Collected {total_records} index records across {len(sets)} hashstore set(s) "
        f"({unique_files} unique file blobs)."
    )

    if args.json_manifest:
        if len(sets) > 1:
            raise SystemExit(
                "Cannot write conflicting relpath variants into a single t2-wlan-hashstore-v1 "
                "JSON manifest; export each source separately and pass repeatable --from-json "
                "when generating --output."
            )
        write_json_manifest(sets[0] if sets else [], args.json_manifest)
        print(f"Wrote JSON manifest: {args.json_manifest}")

    if args.output:
        write_cpp_table(sets, args.output)
        print(f"Wrote C++ table: {args.output}")

    if args.verify_against_kext:
        kext_records = parse_apple_hashstore_kext(args.verify_against_kext)
        gen_records = {(e.digest, e.sha256, e.size) for s in sets for e in s}
        missing = kext_records - gen_records
        extra = gen_records - kext_records
        print(
            f"Verification against {args.verify_against_kext.name}: "
            f"kext={len(kext_records)}, generated={len(gen_records)}, "
            f"matched={len(kext_records & gen_records)}, missing={len(missing)}, extra={len(extra)}"
        )
        if missing:
            print("ERROR: Some stock Hashstore records were not reproduced!", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
