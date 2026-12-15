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

    def test_sep_pm_fallback_stays_opt_in(self):
        self.assertEqual(checker._check_sep_power_management(REPO / "src"), [])
        root = self._copy_src()
        cfg = root / "src" / "t2_config.cpp"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace(
            'state.noAcmFix = !hasBootFlag("-t2acmfallback") || hasBootFlag("-t2noacmfix");',
            'state.noAcmFix = hasBootFlag("-t2noacmfix");'), encoding="utf-8")
        rules = {p["rule"] for p in checker._check_sep_power_management(root / "src")}
        self.assertIn("sep-pm-fallback-default", rules)

    def test_sep_pm_hook_must_be_gated(self):
        root = self._copy_src()
        acm = root / "src" / "t2_acm.cpp"
        acm.write_text(acm.read_text(encoding="utf-8").replace(
            "if (state.isNativeSupported || state.isDormant || state.noAcmFix) {\n"
            "\t\treturn orgShouldJoinPMtreeOnSEPManager",
            "if (state.isNativeSupported) {\n"
            "\t\treturn orgShouldJoinPMtreeOnSEPManager"), encoding="utf-8")
        subjects = {p["subject"] for p in checker._check_sep_power_management(root / "src")
                    if p["rule"] == "sep-pm-hook-ungated"}
        self.assertEqual(subjects, {"hookShouldJoinPMtreeOnSEPManager"})

    def _replace_hash_guard_impl(self, root: Path, return_expr: str) -> None:
        cpp = root / "src" / "t2_manifest.cpp"
        text = cpp.read_text(encoding="utf-8")
        sig = "bool isHashVerifiedManifestPath(const char *path) {"
        start = text.index(sig)
        brace = start + len(sig) - 1
        body = checker._extract_brace_block(text, brace)
        self.assertTrue(body)
        replacement = f"{sig}\n\t(void)path;\n\treturn {return_expr};\n}}"
        cpp.write_text(text[:start] + replacement + text[brace + len(body) :], encoding="utf-8")

    def test_accepts_repo_hash_verified_manifest_guard(self):
        self.assertEqual(checker._check_hash_verified_manifest(REPO / "src"), [])

    def test_detects_missing_or_late_hash_verified_manifest_guard(self):
        root = self._copy_src()
        vfs = root / "src" / "t2_vfs.cpp"
        orig = vfs.read_text(encoding="utf-8")
        vfs.write_text(orig.replace("isHashVerifiedManifestPath", "noopManifestCheck"), encoding="utf-8")
        problems = checker._check_hash_verified_manifest(root / "src")
        self.assertEqual({p["rule"] for p in problems}, {"msu-source-manifest-patched"})
        self.assertEqual({p["subject"] for p in problems}, {"ensureManifestPatched"})

        # Place guard strictly after autoPatchBuildManifest()
        late_vfs = (
            orig.replace("isHashVerifiedManifestPath", "noopManifestCheck")
            .replace(
                "vnode_close(vp, openMode, kctx);",
                "if (isHashVerifiedManifestPath(targetPath)) return false;\n\tvnode_close(vp, openMode, kctx);",
                1,
            )
        )
        vfs.write_text(late_vfs, encoding="utf-8")
        problems = checker._check_hash_verified_manifest(root / "src")
        self.assertEqual({p["subject"] for p in problems}, {"ensureManifestPatched"})

    def test_detects_broken_hash_guard_return_values(self):
        root = self._copy_src()
        self._replace_hash_guard_impl(root, "false")
        subjects = {p["subject"] for p in checker._check_hash_verified_manifest(root / "src")}
        self.assertEqual(subjects, set(checker.HASH_VERIFIED_MANIFEST_PATHS))

        self._replace_hash_guard_impl(root, "true")
        subjects = {p["subject"] for p in checker._check_hash_verified_manifest(root / "src")}
        self.assertEqual(subjects, set(checker.NON_HASH_VERIFIED_MANIFEST_PATHS))

    def test_process_matching_runs_and_reports_findings_cleanly(self):
        res = checker.run_tree(REPO)
        self.assertIsNone(res["fatal"], res)
        self.assertEqual(res["problems"], [], res)


if __name__ == "__main__":
    unittest.main()
