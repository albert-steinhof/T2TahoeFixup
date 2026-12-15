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

    def test_process_matching_runs_and_reports_findings_cleanly(self):
        res = checker.run_tree(REPO)
        self.assertIsNone(res["fatal"], res)
        self.assertIsInstance(res["problems"], list)


if __name__ == "__main__":
    unittest.main()
