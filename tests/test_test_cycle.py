#!/usr/bin/env python3
"""Unit tests for scripts/test_cycle.py and scripts/Verify-T2TahoeFixup-Baseline.command."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_cycle  # noqa: E402

BASELINE_SCRIPT = REPO_ROOT / "scripts" / "Verify-T2TahoeFixup-Baseline.command"


def write_mock_bin(bin_dir: Path, name: str, script_body: str) -> None:
    p = bin_dir / name
    p.write_text("#!/bin/sh\n" + script_body + "\n", encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def build_mock_t2_env(
    root: Path,
    *,
    hw_model: str = "MacBookPro15,4",
    board_id: str = "Mac-53FDB3D8DB8CA971",
    bridge_model: str = "j214kap",
    ap_board_nvram: str = "%18%00%00%00",
    sb_hw_model: str = "j213ap%00",
    sb_policy: str = "%00",
    boot_args: str = "-v -t2dbg",
    leaked_nvram: str = "",
    hv_vmm: str = "0",
    t2_loaded: bool = True,
    t2_ver: str = "1.1.8",
    t2_logs: str = "2026-12-11 kernel: t2fixup: Kernel initialization complete",
    ioservices: set[str] | None = None,
) -> dict[str, str]:
    if ioservices is None:
        ioservices = {
            "X86PlatformPlugin",
            "AppleGraphicsPowerManagement",
            "AppleTopCaseDriverV2",
            "AppleCredentialManager",
            "AppleSEPManager",
        }
    bin_dir = root / "mock_bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    write_mock_bin(
        bin_dir,
        "sw_vers",
        'if [ "$1" = "-productVersion" ]; then echo "26.7.3"; else echo "25G342"; fi',
    )
    write_mock_bin(bin_dir, "uname", 'echo "25.6.0"')
    write_mock_bin(
        bin_dir,
        "sysctl",
        f'if [ "$2" = "hw.model" ]; then echo "{hw_model}"; '
        f'elif [ "$2" = "kern.hv_vmm_present" ]; then echo "{hv_vmm}"; fi',
    )

    cls_checks = "\n".join(
        f'  "{cls}") echo "+-o {cls} <class {cls}, registered, matched, active>" ;;'
        for cls in sorted(ioservices)
    )
    write_mock_bin(
        bin_dir,
        "ioreg",
        f"""if [ "$1" = "-p" ]; then
  cat <<'EOF'
+-o Root  <class IORegistryEntry>
  | "board-id" = <"{board_id}">
  | "bridge-model" = <"{bridge_model}">
  | "BridgeOSHardwareModel" = <"{bridge_model}">
EOF
  exit 0
fi
if [ "$1" = "-c" ]; then
  case "$2" in
{cls_checks}
  esac
fi""",
    )

    nvram_all = f"boot-args\t{boot_args}\n{leaked_nvram}"
    write_mock_bin(
        bin_dir,
        "nvram",
        f"""case "$1" in
  -p) printf '%s\\n' '{nvram_all}' ;;
  *:ApBoardID) printf '%s\\t%s\\n' "$1" '{ap_board_nvram}' ;;
  *:HardwareModel) printf '%s\\t%s\\n' "$1" '{sb_hw_model}' ;;
  *:AppleSecureBootPolicy) printf '%s\\t%s\\n' "$1" '{sb_policy}' ;;
  boot-args) printf 'boot-args\\t%s\\n' '{boot_args}' ;;
esac""",
    )

    kext_lines = ["  120  as.vit9696.Lilu (1.7.2)"]
    if t2_loaded:
        kext_lines.append(f"  121  org.t2tahoefixup.T2TahoeFixup ({t2_ver})")
    write_mock_bin(bin_dir, "kmutil", "cat <<'EOF'\n" + "\n".join(kext_lines) + "\nEOF")
    write_mock_bin(bin_dir, "log", "cat <<'EOF'\n" + t2_logs + "\nEOF")
    write_mock_bin(bin_dir, "bioutil", "exit 0")

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    return env


def make_report_issue(
    number: int,
    *,
    tag: str,
    model: str,
    result: str,
    labels: list[str] | None = None,
    state: str = "open",
    baseline_md: str = "",
) -> dict[str, object]:
    body = (
        f"### Test Cycle Tag\n\n{tag}\n\n"
        f"### Mac Model\n\n{model}\n\n"
        f"### Result\n\n{result}\n\n"
        f"### Baseline Script Output\n\n{baseline_md}\n"
    )
    return {
        "number": number,
        "state": state,
        "labels": [{"name": lbl} for lbl in (labels or ["hardware-test-report"])],
        "body": body,
    }


class TestBaselineCommand(unittest.TestCase):
    @unittest.skipUnless(shutil.which("zsh"), "zsh required to run baseline command")
    def test_dropped_t2_clean_pass_and_ascii_apboard_decoding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # MacBookAir9,1 uses ApBoardID 0x3F which macOS nvram renders as literal '?'
            env = build_mock_t2_env(
                Path(td),
                hw_model="MacBookPro16,2",  # spoofed SMBIOS model
                board_id="Mac-0CFF9C7C2B63DF8D",
                ap_board_nvram="?%00%00%00",
                sb_hw_model="j230kap%00",
            )
            proc = subprocess.run(
                ["zsh", str(BASELINE_SCRIPT), "--tag", "v1.1.8-rc.1"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = test_cycle.extract_baseline_json(proc.stdout)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed["verdict"], "PASS")
            self.assertEqual(parsed["host_class"], "dropped_t2")
            self.assertEqual(parsed["model"], "MacBookAir9,1")
            self.assertEqual(parsed["ap_board_id"], "0x3f")
            self.assertEqual(parsed["checks"]["native_board_id"]["status"], "PASS")
            self.assertEqual(parsed["checks"]["hardware_sep"]["status"], "PASS")
            self.assertEqual(parsed["checks"]["nvram_hygiene"]["status"], "PASS")
            self.assertEqual(parsed["checks"]["scoped_spoof_isolation"]["status"], "PASS")

    @unittest.skipUnless(shutil.which("zsh"), "zsh required to run baseline command")
    def test_detects_board_id_overwrite_and_nvram_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = build_mock_t2_env(
                Path(td),
                board_id="Mac-5F9802EFE386AA28",  # overwritten without -t2spoofboard
                leaked_nvram="bridge-model\tj214kap",
            )
            proc = subprocess.run(
                ["zsh", str(BASELINE_SCRIPT), "--tag", "v1.1.8-rc.1", "--json-only"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["verdict"], "FAIL")
            self.assertEqual(parsed["checks"]["native_board_id"]["status"], "FAIL")
            self.assertEqual(parsed["checks"]["nvram_hygiene"]["status"], "FAIL")

    @unittest.skipUnless(shutil.which("zsh"), "zsh required to run baseline command")
    def test_native_t2_dormancy_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = build_mock_t2_env(
                Path(td),
                hw_model="MacBookPro16,2",
                board_id="Mac-5F9802EFE386AA28",
                ap_board_nvram=">%00%00%00",
                sb_hw_model="j214kap%00",
                t2_logs="2026-12-11 kernel: t2fixup: Genuine native Tahoe model MacBookPro16,2 (Mac-5F9802EFE386AA28); staying dormant",
            )
            proc = subprocess.run(
                ["zsh", str(BASELINE_SCRIPT), "--tag", "v1.1.8-rc.1", "--json-only"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["verdict"], "PASS")
            self.assertEqual(parsed["host_class"], "native_t2")
            self.assertEqual(parsed["checks"]["mode_expected"]["status"], "PASS")


class TestCycleSyncAndGate(unittest.TestCase):
    def _baseline_block(self, *, verdict: str, model: str, kext_version: str = "1.1.8", tag: str = "v1.1.8-rc.1") -> str:
        payload = {
            "schema": 1,
            "cycle_tag": tag,
            "verdict": verdict,
            "host_class": "native_t2" if model == test_cycle.NATIVE_ROW_KEY else "dropped_t2",
            "model": model,
            "kext_version": kext_version,
            "boot_args": "-v -t2dbg",
            "checks": {
                "native_board_id": {"status": "PASS", "detail": "ok"},
                "hardware_sep": {"status": "PASS", "detail": "ok"},
                "nvram_hygiene": {"status": "PASS", "detail": "ok"},
                "scoped_spoof_isolation": {"status": "PASS", "detail": "ok"},
            },
        }
        return f"<!-- t2fixup-baseline:start -->\n```json\n{json.dumps(payload)}\n```\n<!-- t2fixup-baseline:end -->"

    def test_unverified_pass_does_not_satisfy_gate_until_labeled(self) -> None:
        r1 = test_cycle.parse_report_issue(
            make_report_issue(
                10,
                tag="v1.1.8-rc.1",
                model="MacBookPro15,4 (j213ap)",
                result="PASS",
                labels=["hardware-test-report"],
                baseline_md=self._baseline_block(verdict="PASS", model="MacBookPro15,4"),
            )
        )
        r2 = test_cycle.parse_report_issue(
            make_report_issue(
                11,
                tag="v1.1.8-rc.1",
                model="Macmini8,1 (j174ap)",
                result="PASS",
                labels=["hardware-test-report", "verified-report"],
                state="closed",
                baseline_md=self._baseline_block(verdict="PASS", model="Macmini8,1"),
            )
        )
        ev = test_cycle.evaluate_cycle("1.1.8", [r1, r2], min_verified=2)
        self.assertFalse(ev["ready"])
        self.assertEqual(ev["verified_models"], ["Macmini8,1"])
        self.assertEqual(ev["reported_only_models"], ["MacBookPro15,4"])

        # Promote r1 with verified-report -> gate turns READY
        r1_verified = test_cycle.parse_report_issue(
            make_report_issue(
                10,
                tag="v1.1.8-rc.1",
                model="MacBookPro15,4 (j213ap)",
                result="PASS",
                labels=["hardware-test-report", "verified-report"],
                baseline_md=self._baseline_block(verdict="PASS", model="MacBookPro15,4"),
            )
        )
        ev2 = test_cycle.evaluate_cycle("1.1.8", [r1_verified, r2], min_verified=2)
        self.assertTrue(ev2["ready"])
        self.assertEqual(sorted(ev2["verified_models"]), ["MacBookPro15,4", "Macmini8,1"])

    def test_open_fail_blocks_gate_even_with_verified_passes(self) -> None:
        reports = [
            test_cycle.parse_report_issue(
                make_report_issue(
                    10,
                    tag="v1.1.8-rc.1",
                    model="MacBookPro15,4",
                    result="PASS",
                    labels=["hardware-test-report", "verified-report"],
                    baseline_md=self._baseline_block(verdict="PASS", model="MacBookPro15,4"),
                )
            ),
            test_cycle.parse_report_issue(
                make_report_issue(
                    11,
                    tag="v1.1.8-rc.1",
                    model="Macmini8,1",
                    result="PASS",
                    labels=["hardware-test-report", "verified-report"],
                    baseline_md=self._baseline_block(verdict="PASS", model="Macmini8,1"),
                )
            ),
            test_cycle.parse_report_issue(
                make_report_issue(
                    12,
                    tag="v1.1.8-rc.1",
                    model="iMacPro1,1",
                    result="PASS",  # claims PASS but JSON says FAIL -> downgraded to FAIL
                    labels=["hardware-test-report"],
                    baseline_md=self._baseline_block(verdict="FAIL", model="iMacPro1,1"),
                )
            ),
        ]
        ev = test_cycle.evaluate_cycle("1.1.8", reports, min_verified=2)
        self.assertFalse(ev["ready"])
        self.assertEqual(ev["open_fail_issues"], [12])

    def test_version_mismatch_cannot_count_as_verified_pass(self) -> None:
        stale = test_cycle.parse_report_issue(
            make_report_issue(
                15,
                tag="v1.1.8-rc.1",
                model="MacBookPro15,1",
                result="PASS",
                labels=["hardware-test-report", "verified-report"],
                baseline_md=self._baseline_block(verdict="PASS", model="MacBookPro15,1", kext_version="1.1.7"),
            )
        )
        ev = test_cycle.evaluate_cycle("1.1.8", [stale], min_verified=1)
        self.assertFalse(ev["ready"])
        self.assertEqual(ev["verified_models"], [])

    def test_render_and_sync_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            checksums = tmp / "SHA256SUMS.txt"
            checksums.write_text("deadbeef  T2TahoeFixup-1.1.8-Release.zip\n", encoding="utf-8")

            rendered_path = tmp / "cycle.md"
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "test_cycle.py"),
                    "render-issue",
                    "--tag",
                    "v1.1.8-rc.1",
                    "--version",
                    "1.1.8",
                    "--repo",
                    "cook0001/T2TahoeFixup",
                    "--checksums",
                    str(checksums),
                    "--out",
                    str(rendered_path),
                ],
                check=True,
            )
            initial_body = rendered_path.read_text(encoding="utf-8")
            self.assertIn("Status: PENDING", initial_body)
            self.assertIn("deadbeef  T2TahoeFixup-1.1.8-Release.zip", initial_body)

            cycles_json = tmp / "cycles.json"
            cycles_json.write_text(
                json.dumps([{"number": 20, "title": "Test Cycle: v1.1.8-rc.1", "body": initial_body}]),
                encoding="utf-8",
            )
            reports_json = tmp / "reports.json"
            reports_json.write_text(
                json.dumps(
                    [
                        make_report_issue(
                            21,
                            tag="v1.1.8-rc.1",
                            model="MacBookPro15,4 (j213ap)",
                            result="PASS",
                            labels=["hardware-test-report", "verified-report"],
                            baseline_md=self._baseline_block(verdict="PASS", model="MacBookPro15,4"),
                        ),
                        make_report_issue(
                            22,
                            tag="v1.1.8-rc.1",
                            model="Macmini8,1 (j174ap)",
                            result="PASS",
                            labels=["hardware-test-report", "verified-report"],
                            baseline_md=self._baseline_block(verdict="PASS", model="Macmini8,1"),
                        ),
                    ]
                ),
                encoding="utf-8",
            )

            plan_out = tmp / "plan.json"
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "test_cycle.py"),
                    "sync-cycles",
                    "--repo",
                    "cook0001/T2TahoeFixup",
                    "--cycles-json",
                    str(cycles_json),
                    "--reports-json",
                    str(reports_json),
                    "--plan-out",
                    str(plan_out),
                ],
                check=True,
            )
            plan = json.loads(plan_out.read_text(encoding="utf-8"))
            self.assertEqual(len(plan), 1)
            self.assertTrue(plan[0]["changed"])
            self.assertTrue(plan[0]["ready"])
            self.assertIn("Status: READY", plan[0]["body"])
            self.assertIn("deadbeef  T2TahoeFixup-1.1.8-Release.zip", plan[0]["body"])

            # Gate check should pass with rc=0
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "test_cycle.py"),
                    "check-gate",
                    "--version",
                    "1.1.8",
                    "--cycles-json",
                    str(cycles_json),
                    "--reports-json",
                    str(reports_json),
                    "--min-verified",
                    "2",
                ],
                check=True,
            )


if __name__ == "__main__":
    unittest.main()
