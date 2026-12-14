"""Unit tests for scripts/check_panic_risks.py."""

import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "check_panic_risks.py"

spec = importlib.util.spec_from_file_location("check_panic_risks", SCRIPT)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class CheckPanicRisksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def _copy_src(self) -> Path:
        root = self.tmp / "repo"
        shutil.copytree(REPO / "src", root / "src")
        return root

    def test_detects_policy_gate_fail_open_and_accepts_fail_closed(self):
        root = self._copy_src()
        id_cpp = root / "src" / "t2_identity.cpp"

        # Inject a fail-open null-policyObj branch
        id_cpp.write_text(
            "bool evaluateSecureBootPolicyObject(OSObject *policyObj) {\n"
            "  if (!policyObj) {\n"
            "    int32_t d = state.isForced ? kPolicyGateAllowed : kPolicyGateBlocked;\n"
            "    return d == kPolicyGateAllowed;\n"
            "  }\n"
            "  return true;\n"
            "}\n",
            encoding="utf-8",
        )
        rules = {p["rule"] for p in checker._check_policy_gate(root / "src")}
        self.assertIn("policy-gate-fail-open", rules)

        # Replace with a fail-closed null-policyObj branch
        id_cpp.write_text(
            "bool evaluateSecureBootPolicyObject(OSObject *policyObj) {\n"
            "  if (!policyObj) {\n"
            "    publishSecureBootPolicyDecision(kPolicyGateBlocked);\n"
            "    return false;\n"
            "  }\n"
            "  return true;\n"
            "}\n",
            encoding="utf-8",
        )
        self.assertEqual(checker._check_policy_gate(root / "src"), [])

    def test_detects_forbidden_bypass_symbol(self):
        root = self._copy_src()
        (root / "src" / "dummy.cpp").write_text('const char *s = "image4_trust";\n', encoding="utf-8")
        rules = {p["rule"] for p in checker._check_forbidden_symbols(root / "src")}
        self.assertIn("forbidden-bypass-symbol", rules)

    def _add_hash_guard(self, root: Path, body: str, before_patch: bool = True) -> None:
        src = root / "src"
        hpp = src / "t2_manifest.hpp"
        text = hpp.read_text(encoding="utf-8")
        end = text.rfind("}")
        hpp.write_text(text[:end] + "bool isHashVerifiedManifestPath(const char *path);\n" + text[end:], encoding="utf-8")
        with (src / "t2_manifest.cpp").open("a", encoding="utf-8") as cpp:
            cpp.write("\nnamespace t2fixup {\nbool isHashVerifiedManifestPath(const char *path) {\n" + body + "\n}\n}\n")

        vfs = src / "t2_vfs.cpp"
        text = vfs.read_text(encoding="utf-8")
        guard = "\tif (isHashVerifiedManifestPath(targetPath))\n\t\treturn false;\n"
        anchor = "\tbool result = false;\n" if before_patch else "\tvnode_close(vp, openMode, kctx);\n\treturn result;\n"
        self.assertIn(anchor, text)
        vfs.write_text(text.replace(anchor, (guard + anchor) if before_patch else (anchor[:-len("\treturn result;\n")] + guard + "\treturn result;\n"), 1),
                       encoding="utf-8")

    def test_detects_patched_msu_source_manifest(self):
        root = self._copy_src()
        rules = {p["rule"] for p in checker._check_hash_verified_manifest(root / "src")}
        self.assertIn("msu-source-manifest-patched", rules)

    def test_accepts_hash_verified_manifest_guard(self):
        root = self._copy_src()
        self._add_hash_guard(root, '  return path && strstr(path, "/softwareupdate.") && strstr(path, "/source/");')
        self.assertEqual(checker._check_hash_verified_manifest(root / "src"), [])

    def test_detects_hash_guard_that_misses_paths_or_runs_too_late(self):
        root = self._copy_src()
        self._add_hash_guard(root, "  (void)path;\n  return false;")
        subjects = {p["subject"] for p in checker._check_hash_verified_manifest(root / "src")}
        self.assertEqual(subjects, set(checker.HASH_VERIFIED_MANIFEST_PATHS))

        root = self.tmp / "late"
        shutil.copytree(REPO / "src", root / "src")
        self._add_hash_guard(root, "  return path != nullptr;", before_patch=False)
        subjects = {p["subject"] for p in checker._check_hash_verified_manifest(root / "src")}
        self.assertEqual(subjects, {"ensureManifestPatched"})

    def test_process_matching_runs_and_reports_findings_cleanly(self):
        res = checker.run_tree(REPO)
        self.assertIsNone(res["fatal"], res)
        self.assertIsInstance(res["problems"], list)


if __name__ == "__main__":
    unittest.main()
