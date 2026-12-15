"""Tests for .github/scripts/check_bridgepatcher.py against a minimal fake BridgePatcher tree."""

import importlib.util
import shutil
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / ".github" / "scripts" / "check_bridgepatcher.py"

spec = importlib.util.spec_from_file_location("check_bridgepatcher", SCRIPT)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

# T2 Macs as BridgePatcher describes them: (model, board ID, SecureBootModel, dropped)
T2_MACS = [
    ("MacBookAir8,1", "Mac-827FAC58A8FDFA22", "j140k", True),
    ("MacBookAir8,2", "Mac-226CB3C6A851A671", "j140a", True),
    ("MacBookAir9,1", "Mac-0CFF9C7C2B63DF8D", "j230k", True),
    ("MacBookPro15,1", "Mac-937A206F2EE63C01", "j680", True),
    ("MacBookPro15,2", "Mac-827FB448E656EC26", "j132", True),
    ("MacBookPro15,3", "Mac-1E7E29AD0135F9BC", "j780", True),
    ("MacBookPro15,4", "Mac-53FDB3D8DB8CA971", "j213", True),
    ("MacBookPro16,1", "Mac-E1008331FDC96864", "j152f", False),
    ("MacBookPro16,2", "Mac-5F9802EFE386AA28", "j214k", False),
    ("MacBookPro16,3", "Mac-E7203C0F68AA0004", "j223", True),
    ("MacBookPro16,4", "Mac-A61BADE1FDAD7B05", "j215", False),
    ("MacPro7,1", "Mac-27AD2F918AE68F61", "j160", False),
    ("Macmini8,1", "Mac-7BA5B2DFE22DDD8C", "j174", True),
    ("iMac20,1", "Mac-CFF7D910A743CAAF", "j185", False),
    ("iMac20,2", "Mac-AF89B6D9451A490B", "j185f", False),
    ("iMacPro1,1", "Mac-7BA5B2D9E42DDD94", "j137", True),
]


def make_bridgepatcher(root: Path, macs=T2_MACS, boot_arg="-t2tahoeforce") -> None:
    pkg = root / "bridgepatcher"
    (pkg / "datasets").mkdir(parents=True)
    (pkg / "efi_builder").mkdir()
    (pkg / "__init__.py").write_text("raise ImportError('the package itself must never be imported')\n")
    (pkg / "datasets" / "os_data.py").write_text(textwrap.dedent("""\
        import enum
        raise RuntimeError('datasets must be parsed via ast, never executed')
        class os_data(enum.IntEnum):
            sequoia = 24
            tahoe = 25
            max_os = 99
    """))
    (pkg / "datasets" / "model_array.py").write_text(
        "raise RuntimeError('datasets must be parsed via ast, never executed')\n"
        "T2Macs = [\n" + "".join(f"    {m!r},\n" for m, *_ in macs) + "]\n")
    entries = "".join(
        f"    {m!r}: {{'Board ID': {b!r}, 'SecureBootModel': {s!r}, "
        f"'Max OS Supported': os_data.os_data.{'sequoia' if dropped else 'max_os'}, "
        f"'Stock GPUs': [device_probe.Intel.Archs.Coffee_Lake]}},\n"
        for m, b, s, dropped in macs)
    (pkg / "datasets" / "smbios_data.py").write_text(
        "from ..detections import device_probe\nfrom . import os_data\n"
        "raise RuntimeError('datasets must be parsed via ast, never executed')\n\n"
        "smbios_dictionary = {\n" + entries +
        "    'iMac19,1': {'Board ID': 'Mac-AA95B1DDAB278B95', 'Max OS Supported': os_data.os_data.max_os},\n}\n")
    (pkg / "efi_builder" / "security.py").write_text(
        '"""Module docstring mentioning -t2docstringonly must be ignored."""\n'
        "# -t2commentonly must be ignored\n"
        "def build():\n"
        '    """Function docstring mentioning -t2funcdoc must be ignored."""\n'
        f"    return f'keepsyms=1 {boot_arg}'\n")


class CheckBridgePatcherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def kext_copy(self) -> Path:
        root = self.tmp / "kext"
        shutil.copytree(REPO / "src", root / "src")
        shutil.copy(REPO / "README.md", root / "README.md")
        return root

    def run_check(self, kext_root: Path, **bp_kwargs):
        bp_root = self.tmp / "bp"
        make_bridgepatcher(bp_root, **bp_kwargs)
        bp = checker.read_bridgepatcher(bp_root)
        return checker.run_tree(kext_root, bp)

    def test_current_source_passes(self):
        result = self.run_check(REPO)
        self.assertIsNone(result["fatal"])
        self.assertEqual(result["problems"], [])

    def test_missing_dropped_board_id_is_reported(self):
        root = self.kext_copy()
        config = root / "src" / "t2_config.cpp"
        config.write_text(config.read_text().replace('"Mac-7BA5B2DFE22DDD8C", // Macmini8,1\n', ""))
        rules = {(p["rule"], p["subject"].split()[0]) for p in self.run_check(root)["problems"]}
        self.assertIn(("dropped-board-id", "Macmini8,1"), rules)

    def test_unknown_boot_arg_is_reported(self):
        problems = self.run_check(REPO, boot_arg="-t2newflag")["problems"]
        self.assertEqual([(p["rule"], p["subject"]) for p in problems], [("unknown-boot-arg", "-t2newflag")])

    def test_docstrings_are_ignored_and_fstrings_are_checked(self):
        bp_root = self.tmp / "bp-doc"
        make_bridgepatcher(bp_root, boot_arg="-t2tahoeforce")
        (bp_root / "bridgepatcher" / "efi_builder" / "extra.py").write_text(
            'class Helper:\n'
            '    """Class docstring with -t2classdoc must be ignored."""\n'
            '    def make(self, extra):\n'
            '        return f"-v {extra} -t2fstringflag"\n'
        )
        bp = checker.read_bridgepatcher(bp_root)
        self.assertNotIn("-t2docstringonly", bp["boot_args"])
        self.assertNotIn("-t2funcdoc", bp["boot_args"])
        self.assertNotIn("-t2classdoc", bp["boot_args"])
        self.assertIn("-t2fstringflag", bp["boot_args"])
        problems = checker.run_tree(REPO, bp)["problems"]
        self.assertEqual([(p["rule"], p["subject"]) for p in problems], [("unknown-boot-arg", "-t2fstringflag")])

    def test_new_dropped_mac_in_bridgepatcher_is_reported(self):
        macs = [(m, b, s, True if m == "MacBookPro16,1" else d) for m, b, s, d in T2_MACS]
        rules = {p["rule"] for p in self.run_check(REPO, macs=macs)["problems"]}
        self.assertTrue({"dropped-board-id", "dropped-bridge-model", "manifest-identity",
                         "native-model", "readme-model"} <= rules, rules)

    def test_typo_board_id_is_reported(self):
        root = self.kext_copy()
        config = root / "src" / "t2_config.cpp"
        config.write_text(config.read_text().replace('"Mac-0CFF9C7C2B63DF8D"', '"Mac-0CFF9C7C2B63DF8E"', 1))
        rules = {p["rule"] for p in self.run_check(root)["problems"]}
        self.assertIn("unknown-board-id", rules)
        self.assertIn("dropped-board-id", rules)

    def test_unreadable_source_is_fatal(self):
        root = self.kext_copy()
        (root / "src" / "t2_manifest.cpp").unlink()
        self.assertIsNotNone(self.run_check(root)["fatal"])

    def test_not_a_bridgepatcher_tree(self):
        with self.assertRaises(checker.SourceError):
            checker.read_bridgepatcher(self.tmp)

    def test_wifi_crosscheck_passes_and_catches_drift(self):
        bp_root = self.tmp / "bp-wifi"
        make_bridgepatcher(bp_root)
        (bp_root / "bridgepatcher" / "support").mkdir(parents=True, exist_ok=True)
        (bp_root / "bridgepatcher" / "datasets" / "t2_wifi_data.py").write_text(textwrap.dedent("""\
            raise RuntimeError('must not execute')
            T2_DROPPED_WIFI_VERIFIED_MODELS = {
                'MacBookAir8,1': ('BCM4355', 'C-4355__s-C1'),
                'MacBookAir8,2': ('BCM4355', 'C-4355__s-C1'),
            }
            T2_DROPPED_WIFI_PENDING_MODELS = {
                'MacBookPro15,4': ('BCM4377b', 'C-4377__'),
                'MacBookPro16,3': ('BCM4377b', 'C-4377__'),
                'MacBookAir9,1': ('BCM4377b', 'C-4377__'),
            }
            T2_DROPPED_WIFI_CHIP_DEVICE_IDS = {'BCM4355': 0x43DC, 'BCM4377b': 0x4488}
            T2_WIFI_VERIFIED_MANIFESTS = {
                'C-4355__s-C1': {
                    'hawaii.trx': ('da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606', 727952),
                },
            }
        """))
        (bp_root / "bridgepatcher" / "support" / "t2_wifi_firmware.py").write_text(textwrap.dedent("""\
            from pathlib import Path
            raise RuntimeError('must not execute')
            LOCAL_WIFI_FIRMWARE_ROOT = Path('usr/local/share/firmware/wifi')
            SYSTEM_WIFI_FIRMWARE_ROOT = Path('usr/share/firmware/wifi')
        """))

        bp = checker.read_bridgepatcher(bp_root)
        self.assertEqual(checker.run_tree(REPO, bp)["problems"], [])

        # Inject drift: mismatched SHA-256 digest and extra PCI device ID
        (bp_root / "bridgepatcher" / "datasets" / "t2_wifi_data.py").write_text(textwrap.dedent(f"""\
            T2_DROPPED_WIFI_VERIFIED_MODELS = {{'MacBookAir8,1': ('BCM4355', 'C-4355__s-C1')}}
            T2_DROPPED_WIFI_PENDING_MODELS = {{}}
            T2_DROPPED_WIFI_CHIP_DEVICE_IDS = {{'BCM4355': 0x43DC, 'BCM9999': 0x9999}}
            T2_WIFI_VERIFIED_MANIFESTS = {{
                'C-4355__s-C1': {{'hawaii.trx': ('{'0' * 64}', 123)}},
            }}
        """))
        bp_drift = checker.read_bridgepatcher(bp_root)
        rules = {p["rule"] for p in checker.run_tree(REPO, bp_drift)["problems"]}
        self.assertTrue({"wifi-dropped-model", "wifi-pci-id", "wifi-manifest-digest"} <= rules, rules)

    def test_wifi_multi_revision_manifests_crosscheck(self):
        bp_root = self.tmp / "bp-wifi-multi"
        make_bridgepatcher(bp_root)
        (bp_root / "bridgepatcher" / "support").mkdir(parents=True, exist_ok=True)
        (bp_root / "bridgepatcher" / "datasets" / "t2_wifi_data.py").write_text(textwrap.dedent("""\
            T2_DROPPED_WIFI_VERIFIED_MODELS = {
                'MacBookAir8,1': ('BCM4355', 'C-4355__s-C1'),
                'MacBookAir8,2': ('BCM4355', 'C-4355__s-C1'),
            }
            T2_DROPPED_WIFI_PENDING_MODELS = {
                'MacBookPro15,4': ('BCM4377b', 'C-4377__'),
                'MacBookPro16,3': ('BCM4377b', 'C-4377__'),
                'MacBookAir9,1': ('BCM4377b', 'C-4377__'),
            }
            T2_DROPPED_WIFI_CHIP_DEVICE_IDS = {'BCM4355': 0x43DC, 'BCM4377b': 0x4488}
            T2_WIFI_VERIFIED_MANIFESTS = {
                'C-4355__s-C1': {
                    'hawaii.trx': ('da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606', 727952),
                },
            }
            T2_WIFI_VERIFIED_MANIFEST_REVISIONS = {
                'C-4355__s-C1': {
                    'Sonoma 14.6.1-14.8.9 (9.30.503.0.32.5.87)': {
                        'hawaii.trx': ('396d62da84fb2eb01264165f2740913deca1289c4341f94afc300c978f749dee', 735337),
                    },
                    'Monterey 12.7.4 (9.30.464.0.32.5.67)': {
                        'hawaii.trx': ('da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606', 727952),
                    },
                },
            }
        """))
        (bp_root / "bridgepatcher" / "support" / "t2_wifi_firmware.py").write_text(textwrap.dedent("""\
            from pathlib import Path
            LOCAL_WIFI_FIRMWARE_ROOT = Path('usr/local/share/firmware/wifi')
            SYSTEM_WIFI_FIRMWARE_ROOT = Path('usr/share/firmware/wifi')
        """))

        bp = checker.read_bridgepatcher(bp_root)
        self.assertEqual(checker.run_tree(REPO, bp)["problems"], [])

        # Drift inside a secondary revision must be caught
        (bp_root / "bridgepatcher" / "datasets" / "t2_wifi_data.py").write_text(textwrap.dedent(f"""\
            T2_DROPPED_WIFI_VERIFIED_MODELS = {{
                'MacBookAir8,1': ('BCM4355', 'C-4355__s-C1'),
                'MacBookAir8,2': ('BCM4355', 'C-4355__s-C1'),
            }}
            T2_DROPPED_WIFI_PENDING_MODELS = {{
                'MacBookPro15,4': ('BCM4377b', 'C-4377__'),
                'MacBookPro16,3': ('BCM4377b', 'C-4377__'),
                'MacBookAir9,1': ('BCM4377b', 'C-4377__'),
            }}
            T2_DROPPED_WIFI_CHIP_DEVICE_IDS = {{'BCM4355': 0x43DC, 'BCM4377b': 0x4488}}
            T2_WIFI_VERIFIED_MANIFESTS = {{}}
            T2_WIFI_VERIFIED_MANIFEST_REVISIONS = {{
                'C-4355__s-C1': {{
                    'Bad': {{'hawaii.trx': ('{'f' * 64}', 735337)}},
                }},
            }}
        """))
        bp_bad = checker.read_bridgepatcher(bp_root)
        self.assertEqual(
            [(p["rule"], p["subject"]) for p in checker.run_tree(REPO, bp_bad)["problems"]],
            [("wifi-manifest-digest", "C-4355__s-C1/hawaii.trx")],
        )


if __name__ == "__main__":
    unittest.main()
