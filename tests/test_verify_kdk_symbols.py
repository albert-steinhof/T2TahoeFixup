"""Unit tests for scripts/verify_kdk_symbols.py."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "verify_kdk_symbols.py"

spec = importlib.util.spec_from_file_location("verify_kdk_symbols", SCRIPT)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class VerifyKdkSymbolsTest(unittest.TestCase):
    def test_extracts_all_current_hooked_symbols(self):
        by_target = verifier.extract_hooked_symbols(REPO / "src")
        self.assertIn("kernel", by_target)
        self.assertIn("_namei", by_target["kernel"])
        self.assertIn("_sysctl__children", by_target["kernel"])
        self.assertIn("_vfs_context_kernel", by_target["kernel"])
        self.assertIn("__ZNK9IODTNVRAM27copyPropertyWithGUIDAndNameEPKhPKc", by_target["kernel"])
        self.assertIn("__ZNK13AppleEFINVRAM12copyPropertyEPK8OSSymbolb", by_target["AppleEFINVRAM"])
        self.assertIn("__ZN14ACMKernelUtils16getEOSDeviceTypeEv", by_target["AppleCredentialManager"])
        self.assertEqual(len(by_target["AppleBCMWLANCoreMac"]), 4)

    def test_extracts_image4_symbols_and_ignores_comments(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "sample.cpp").write_text(
                '// patcher.solveSymbol(index, "__img4_comment_only");\n'
                'patcher.solveSymbol(index, "__img4_chip_cryptex1_boot_x86");\n'
                'KernelPatcher::RouteRequest req("_img4_firmware_execute", fn, orig);\n',
                encoding="utf-8",
            )
            by_target = verifier.extract_hooked_symbols(src)
            self.assertEqual(
                by_target,
                {"AppleImage4": ["__img4_chip_cryptex1_boot_x86", "_img4_firmware_execute"]},
            )


if __name__ == "__main__":
    unittest.main()
