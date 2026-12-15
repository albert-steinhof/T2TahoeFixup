#!/usr/bin/env python3
"""Unit tests for wifi/scripts/generate_hashstore_table.py and Info.plist personalities."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GEN_PATH = REPO_ROOT / "wifi" / "scripts" / "generate_hashstore_table.py"
ABI_PATH = REPO_ROOT / "wifi" / "scripts" / "verify_hashstore_abi.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gen = _load_module("generate_hashstore_table", GEN_PATH)
abi = _load_module("verify_hashstore_abi", ABI_PATH)


def _make_entry(relpath: str, payload: bytes):
    return gen.FirmwareEntry(
        relpath=relpath,
        digest=hashlib.sha256(relpath.encode("utf-8")).digest(),
        sha256=hashlib.sha256(payload).digest(),
        size=len(payload),
    )


def _write_manifest(path: Path, entries) -> None:
    gen.write_json_manifest(entries, path)


class TestHashstoreGenerator(unittest.TestCase):
    def test_committed_manifests_match_committed_table(self) -> None:
        manifests = sorted((REPO_ROOT / "wifi" / "manifests").glob("*.json"))
        self.assertGreaterEqual(len(manifests), 1)
        committed_inc = REPO_ROOT / "wifi" / "T2WLANHashstore" / "hashstore_table.inc"

        entries = []
        for manifest in manifests:
            entries.extend(gen.load_json_manifest(manifest))
        sets = gen.pack_hashstore_sets(entries)
        self.assertGreaterEqual(len(sets), 1)
        self.assertLessEqual(len(sets), gen.MAX_HASHSTORE_SETS)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "hashstore_table.inc"
            gen.write_cpp_table(sets, out)
            self.assertEqual(out.read_text(encoding="utf-8"), committed_inc.read_text(encoding="utf-8"))

    def test_disjoint_chips_pack_into_single_set(self) -> None:
        c4355 = [
            _make_entry("C-4355__s-C1/hawaii.trx", b"hawaii-v1"),
            _make_entry("C-4355__s-C1/hawaii.clmb", b"clmb-v1"),
        ]
        c4377 = [
            _make_entry("C-4377__s-B3/fiji.trx", b"fiji-v1"),
            _make_entry("C-4377__s-B3/fiji.clmb", b"fiji-clmb-v1"),
        ]

        sets = gen.pack_hashstore_sets(c4355 + c4377)
        self.assertEqual(len(sets), 1)
        self.assertEqual([e.relpath for e in sets[0]], sorted(e.relpath for e in c4355 + c4377))

    def test_conflicting_variants_partition_across_sets_with_dedup(self) -> None:
        monterey = [
            _make_entry("C-4355__s-C1/hawaii.trx", b"monterey-trx"),
            _make_entry("C-4355__s-C1/hawaii-X0.trx", b"monterey-trx"),
            _make_entry("C-4355__s-C1/hawaii.clmb", b"shared-clmb"),
        ]
        sequoia = [
            _make_entry("C-4355__s-C1/hawaii.trx", b"sequoia-trx"),
            _make_entry("C-4355__s-C1/hawaii-X0.trx", b"sequoia-trx"),
            _make_entry("C-4355__s-C1/hawaii.clmb", b"shared-clmb"),
            _make_entry("C-4377__s-B3/fiji.trx", b"fiji-trx"),
        ]

        sets = gen.pack_hashstore_sets(monterey + sequoia)
        self.assertEqual(len(sets), 2)

        # Set 0 gets all unique relpaths (first-seen variants + disjoint C-4377).
        self.assertEqual(
            [e.relpath for e in sets[0]],
            [
                "C-4355__s-C1/hawaii-X0.trx",
                "C-4355__s-C1/hawaii.clmb",
                "C-4355__s-C1/hawaii.trx",
                "C-4377__s-B3/fiji.trx",
            ],
        )
        # Set 1 gets only the two relpaths whose content differed from Set 0.
        self.assertEqual(
            [e.relpath for e in sets[1]],
            [
                "C-4355__s-C1/hawaii-X0.trx",
                "C-4355__s-C1/hawaii.trx",
            ],
        )

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "hashstore_table.inc"
            gen.write_cpp_table(sets, out)
            text = out.read_text(encoding="utf-8")

        # 4 unique blobs: monterey-trx, shared-clmb, fiji-trx, sequoia-trx.
        self.assertIn("kHashstoreSHAs[4]", text)
        self.assertIn("kHashstoreImageRecords[4]", text)
        # 4 unique relpath digests (shared across sets).
        self.assertIn("kHashstoreDigests[4]", text)
        # 4 records in Set 0 + 2 records in Set 1 = 6 index records.
        self.assertIn("kHashstoreIndexRecords[6]", text)
        self.assertIn("kT2WLANHashstoreRecordPtrs[6]", text)
        self.assertIn("kT2WLANHashstoreIndexTable[2]", text)
        self.assertIn("4ULL,\n\t\t&kT2WLANHashstoreRecordPtrs[0],", text)
        self.assertIn("2ULL,\n\t\t&kT2WLANHashstoreRecordPtrs[4],", text)
        self.assertIn("kT2WLANHashstoreSetCount = 2ULL;", text)

    def test_max_sets_limit_enforced(self) -> None:
        four_variants = [
            _make_entry("C-4355__s-C1/hawaii.trx", f"v{i}".encode("ascii"))
            for i in range(gen.MAX_HASHSTORE_SETS)
        ]
        sets = gen.pack_hashstore_sets(four_variants)
        self.assertEqual(len(sets), gen.MAX_HASHSTORE_SETS)

        five_variants = four_variants + [_make_entry("C-4355__s-C1/hawaii.trx", b"v-overflow")]
        with self.assertRaises(SystemExit):
            gen.pack_hashstore_sets(five_variants)

    def test_empty_table_emission(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "hashstore_table.inc"
            gen.write_cpp_table([], out)
            text = out.read_text(encoding="utf-8")
        self.assertIn("kT2WLANHashstoreSetCount = 0ULL;", text)
        self.assertIn("kT2WLANHashstoreIndices = nullptr;", text)

    def test_cli_repeatable_from_json_and_firmware_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            m1 = root / "m1.json"
            m2 = root / "m2.json"
            _write_manifest(m1, [_make_entry("C-4355__s-C1/hawaii.trx", b"build-1")])
            _write_manifest(m2, [_make_entry("C-4355__s-C1/hawaii.trx", b"build-2")])

            fw_dir = root / "fw"
            chip_dir = fw_dir / "C-4377__s-B3"
            chip_dir.mkdir(parents=True)
            (chip_dir / "fiji.trx").write_bytes(b"fiji-payload")
            (chip_dir / "fiji-link.trx").symlink_to("fiji.trx")

            out_inc = root / "out.inc"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(GEN_PATH),
                    "--from-json",
                    str(m1),
                    "--from-json",
                    str(m2),
                    "--firmware-dir",
                    str(fw_dir),
                    "--output",
                    str(out_inc),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("across 2 hashstore set(s)", proc.stdout)
            text = out_inc.read_text(encoding="utf-8")
            self.assertIn("kT2WLANHashstoreSetCount = 2ULL;", text)
            self.assertIn("C-4377__s-B3/fiji-link.trx", text)

            # Writing a single v1 JSON manifest must reject conflicting variants.
            bad = subprocess.run(
                [
                    sys.executable,
                    str(GEN_PATH),
                    "--from-json",
                    str(m1),
                    "--from-json",
                    str(m2),
                    "--json-manifest",
                    str(root / "merged.json"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("t2-wlan-hashstore-v1", bad.stderr)

            # Single-source --json-manifest round-trips cleanly.
            roundtrip = root / "fiji.json"
            subprocess.run(
                [
                    sys.executable,
                    str(GEN_PATH),
                    "--firmware-dir",
                    str(fw_dir),
                    "--json-manifest",
                    str(roundtrip),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(roundtrip.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], "t2-wlan-hashstore-v1")
            self.assertEqual(payload["count"], 2)

    def test_tracked_info_plists_match_personality_slots(self) -> None:
        abi.check_plists(
            REPO_ROOT / "wifi" / "T2WLANHashstore" / "Info.plist",
            REPO_ROOT / "wifi" / "T2WLANInjector.kext" / "Contents" / "Info.plist",
        )


if __name__ == "__main__":
    unittest.main()
