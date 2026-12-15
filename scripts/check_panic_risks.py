#!/usr/bin/env python3
"""check_panic_risks.py: check T2TahoeFixup source for kernel panic & spoofing regressions.

Checks:
  policy-gate-fail-open   evaluateSecureBootPolicyObject() must fail closed when
                          AppleSecureBootPolicy is absent/unreadable, even under
                          -t2tahoeforce.
  forbidden-bypass-symbol deprecated unsafe hook targets (image4_trust,
                          _vnode_lookupat, cs_enforcement) must not reappear in src/.
  unreviewed-spoof        compile src/t2_manifest.cpp with a host harness and verify
                          that Cryptex/Safari, firmware/bridgeOS updaters, boot
                          daemons, diagnostics, and unrelated com.apple.Mobile*
                          daemons never match isApBoardIdSpoofProcess() or
                          isBuildManifestPatchProcess() in full, 32-char p_name, or
                          16-char p_comm form.
  missing-spoof-target    verify core Stage 2 MSU/Cryptex processes still match.
  sep-pm-fallback-default the AppleCredentialManager software fallback, which
                          takes ACM off the SEP manager's power-management
                          tree, must stay opt-in (-t2acmfallback). On by
                          default, ACM's SEP traffic is no longer brought down
                          in step with the SEP at shutdown, sleep or a forced
                          power-off - the state that ends in SEP request
                          timeouts on the next boot.
  sep-pm-hook-ungated     every ACM hook must hand back the original result
                          when the fallback is off (-t2noacmfix / no
                          -t2acmfallback), dormant, or on a natively supported
                          model.

Usage:
  check_panic_risks.py --root DIR [--baseline DIR] [--json OUT] [--summary OUT.md]

Exit code: 0 = OK, 1 = new problems found, 2 = check could not run.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORBIDDEN_BYPASS_SYMBOLS = (
    "image4_trust",
    "_vnode_lookupat",
    "cs_enforcement",
)

# Real macOS 26 system, Cryptex/Safari, firmware/bridgeOS updater, and diagnostic
# process names that must never receive spoofed ApBoardID or patched BuildManifest.
NEVER_SPOOF_PROCESSES = (
    "Safari",
    "com.apple.WebKit.WebContent",
    "com.apple.Safari.SafeBrowsing.Service",
    "launchd",
    "launchd_sim",
    "kernel_task",
    "bridgeosupdated",
    "bridgeOSUpdate",
    "bosUpdateProxy",
    "bosreporter",
    "boswatcher",
    "FirmwareUpdateLauncher",
    "efiupdater",
    "remoted",
    "eoshostd",
    "multiversed",
    "xartstorageremoted",
    "com.apple.MobileAsset.DownloadService.Builtin",
    "com.apple.MobileAsset.AssetServ",
    "com.apple.MobileInstallationHelperService",
    "cryptexctl.research",
    "installer-core",
    "installerauthagent",
    "installerdiagd",
    "installerdiagwatcher",
    "Install macOSFake",
    "mobileassetd",
    "ioreg",
    "nvram",
    "system_profiler",
    "BridgePatcher",
    "PatchCraft-Diagnostics",
)

# Core MSU / Cryptex / installer processes that must match isApBoardIdSpoofProcess().
MUST_MATCH_APBOARD_PROCESSES = (
    "com.apple.MobileSoftwareUpdate.UpdateBrainService",
    "com.apple.MobileSoftwareUpdate.CleanupPreparePathService",
    "com.apple.MobileSoftwareUpdate.CryptegraftService",
    "com.apple.NRD.UpdateBrainService",
    "OSInstaller",
    "cryptexd",
    "cryptexctl",
    "bootinstalld",
    "ramrod",
)

PROCMATCH_HARNESS = r"""
#include "t2_manifest.hpp"
#include <cstdio>
#include <cstring>
#include <string>

int main() {
    char line[512];
    while (std::fgets(line, sizeof(line), stdin)) {
        size_t len = std::strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        bool ap = t2fixup::isApBoardIdSpoofProcess(line);
        bool bm = t2fixup::isBuildManifestPatchProcess(line);
        std::printf("%d %d %s\n", ap ? 1 : 0, bm ? 1 : 0, line);
    }
    return 0;
}
"""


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


def _extract_brace_block(text: str, start_brace: int) -> str:
    depth = 0
    for idx in range(start_brace, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace : idx + 1]
    return ""


def _check_policy_gate(src_dir: Path) -> list[dict[str, str]]:
    id_path = src_dir / "t2_identity.cpp"
    if not id_path.is_file():
        return [{"rule": "source-unreadable", "subject": "src/t2_identity.cpp", "message": "file missing"}]
    clean = _strip_comments(id_path.read_text(encoding="utf-8"))
    m_fn = re.search(r"\bevaluateSecureBootPolicyObject\s*\([^)]*\)\s*\{", clean)
    if not m_fn:
        return [{"rule": "source-unreadable", "subject": "evaluateSecureBootPolicyObject", "message": "function not found in src/t2_identity.cpp"}]
    fn_body = _extract_brace_block(clean, m_fn.end() - 1)
    m_null = re.search(r"\bif\s*\(\s*!policyObj\s*\)\s*\{", fn_body)
    if not m_null:
        return [{"rule": "policy-gate-fail-open", "subject": "evaluateSecureBootPolicyObject", "message": "missing explicit if (!policyObj) fail-closed guard"}]
    null_block = _extract_brace_block(fn_body, m_null.end() - 1)
    if "isForced" in null_block or "kPolicyGateAllowed" in null_block:
        return [{
            "rule": "policy-gate-fail-open",
            "subject": "evaluateSecureBootPolicyObject",
            "message": "null AppleSecureBootPolicy branch allows spoofing via -t2tahoeforce / kPolicyGateAllowed; must fail closed",
        }]
    return []


def _check_forbidden_symbols(src_dir: Path) -> list[dict[str, str]]:
    problems: list[dict[str, str]] = []
    for path in sorted(src_dir.glob("*")):
        if path.suffix not in (".c", ".cpp", ".h", ".hpp"):
            continue
        clean = _strip_comments(path.read_text(encoding="utf-8"))
        for sym in FORBIDDEN_BYPASS_SYMBOLS:
            if f'"{sym}"' in clean:
                problems.append({
                    "rule": "forbidden-bypass-symbol",
                    "subject": f"src/{path.name}",
                    "message": f"references forbidden legacy bypass symbol {sym!r}",
                })
    return problems


ACM_GATE_FLAGS = ("state.noAcmFix", "state.isDormant", "state.isNativeSupported")


def _check_sep_power_management(src_dir: Path) -> list[dict[str, str]]:
    problems: list[dict[str, str]] = []
    cfg_path, acm_path = src_dir / "t2_config.cpp", src_dir / "t2_acm.cpp"
    for path in (cfg_path, acm_path):
        if not path.is_file():
            return [{"rule": "source-unreadable", "subject": f"src/{path.name}", "message": "file missing"}]

    cfg = _strip_comments(cfg_path.read_text(encoding="utf-8"))
    m_assign = re.search(r"\bstate\.noAcmFix\s*=\s*([^;]+);", cfg)
    if not m_assign:
        problems.append({"rule": "source-unreadable", "subject": "state.noAcmFix",
                         "message": "assignment not found in src/t2_config.cpp"})
    elif not re.match(r"\s*!\s*hasBootFlag\s*\(\s*\"-t2acmfallback\"\s*\)", m_assign.group(1)):
        problems.append({
            "rule": "sep-pm-fallback-default",
            "subject": "state.noAcmFix",
            "message": "the ACM software fallback is no longer opt-in via -t2acmfallback "
                       f"(noAcmFix = {m_assign.group(1).strip()}); with it on by default ACM leaves the SEP "
                       "manager's power-management tree and a shutdown, sleep or forced power-off can leave "
                       "SEP requests pending into the next boot",
        })

    acm = _strip_comments(acm_path.read_text(encoding="utf-8"))
    hooks = re.findall(r"\b(hook[A-Za-z0-9]+)\s*\([^)]*\)\s*\{", acm)
    hooks = [h for h in dict.fromkeys(hooks) if h != "hookAcmSymbols"]
    if not hooks:
        problems.append({"rule": "source-unreadable", "subject": "src/t2_acm.cpp",
                         "message": "no ACM hook functions found"})
    for hook in hooks:
        m_fn = re.search(rf"\b{hook}\s*\([^)]*\)\s*\{{", acm)
        body = _extract_brace_block(acm, m_fn.end() - 1)
        m_if = re.search(r"\bif\s*\(([^{]*)\)\s*\{", body)
        first_block = _extract_brace_block(body, m_if.end() - 1) if m_if else ""
        missing = [f for f in ACM_GATE_FLAGS if not m_if or f not in m_if.group(1)]
        if missing or not re.search(r"\breturn\s+org[A-Za-z0-9]+\s*\?", first_block):
            problems.append({
                "rule": "sep-pm-hook-ungated",
                "subject": hook,
                "message": "doesn't start by returning the original ACM result when "
                           + (", ".join(missing) if missing else "the fallback is off")
                           + " - the software fallback would run on Macs that never opted in",
            })
    return problems


def _name_forms(name: str) -> list[str]:
    return list(dict.fromkeys(form for form in (name, name[:32], name[:16]) if form))


def _find_cxx() -> str:
    for cand in ("clang++", "g++"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("no C++ compiler (clang++ or g++) found")


def _check_process_matching(src_dir: Path) -> list[dict[str, str]]:
    manifest_cpp = src_dir / "t2_manifest.cpp"
    if not manifest_cpp.is_file():
        return [{"rule": "source-unreadable", "subject": "src/t2_manifest.cpp", "message": "file missing"}]

    cxx = _find_cxx()
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        harness_cpp = td_path / "procmatch.cpp"
        harness_bin = td_path / "procmatch"
        harness_cpp.write_text(PROCMATCH_HARNESS, encoding="utf-8")

        cmd = [cxx, "-std=c++17", "-O1", f"-I{src_dir}", str(manifest_cpp), str(harness_cpp), "-o", str(harness_bin)]
        comp = subprocess.run(cmd, text=True, capture_output=True)
        if comp.returncode != 0:
            raise RuntimeError(f"compiling process-match harness failed: {comp.stderr.strip()[:400]}")

        all_forms: list[str] = []
        for proc in NEVER_SPOOF_PROCESSES + MUST_MATCH_APBOARD_PROCESSES:
            all_forms.extend(_name_forms(proc))
        unique_forms = list(dict.fromkeys(all_forms))

        run = subprocess.run([str(harness_bin)], input="\n".join(unique_forms) + "\n", text=True, capture_output=True, check=True)
        results: dict[str, tuple[bool, bool]] = {}
        for line in run.stdout.splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3:
                results[parts[2]] = (parts[0] == "1", parts[1] == "1")

    problems: list[dict[str, str]] = []
    for proc in NEVER_SPOOF_PROCESSES:
        matched_ap = [f for f in _name_forms(proc) if results.get(f, (False, False))[0]]
        matched_bm = [f for f in _name_forms(proc) if results.get(f, (False, False))[1]]
        if matched_ap:
            problems.append({
                "rule": "unreviewed-spoof",
                "subject": proc,
                "message": f"matches isApBoardIdSpoofProcess() via {', '.join(matched_ap)}",
            })
        if matched_bm:
            problems.append({
                "rule": "unreviewed-spoof",
                "subject": proc,
                "message": f"matches isBuildManifestPatchProcess() via {', '.join(matched_bm)}",
            })

    for proc in MUST_MATCH_APBOARD_PROCESSES:
        if not results.get(proc, (False, False))[0]:
            problems.append({
                "rule": "missing-spoof-target",
                "subject": proc,
                "message": "expected MSU/Cryptex process no longer matches isApBoardIdSpoofProcess()",
            })

    return problems


def run_tree(root: Path) -> dict:
    src_dir = root / "src"
    if not src_dir.is_dir():
        return {"fatal": f"{src_dir} does not exist", "problems": []}
    try:
        problems = (
            _check_policy_gate(src_dir)
            + _check_forbidden_symbols(src_dir)
            + _check_sep_power_management(src_dir)
            + _check_process_matching(src_dir)
        )
    except Exception as error:
        return {"fatal": str(error), "problems": []}
    return {"fatal": None, "problems": problems}


def _key(p: dict[str, str]) -> tuple[str, str, str]:
    return (p["rule"], p["subject"], p["message"])


def _table(items: list[dict[str, str]]) -> list[str]:
    def cell(s: str) -> str:
        return str(s).replace("|", "\\|").replace("\n", " ")
    return ["| Rule | Where | Problem |", "|---|---|---|"] + [
        f"| `{cell(p['rule'])}` | `{cell(p['subject'])}` | {cell(p['message'])} |" for p in items
    ]


def write_summary(path: Path, result: dict) -> None:
    lines = ["## T2TahoeFixup Panic-Risk Check", ""]
    if result["fatal"]:
        lines.append(f"❌ Check could not run: `{result['fatal']}`")
    elif result["new"]:
        lines.append(f"❌ {len(result['new'])} new panic risk(s)")
    else:
        lines.append("✅ No new panic or process-spoofing risks detected.")
    for title, items in (("Problems", result["new"]), ("Already on the base branch", result["known"])):
        if items:
            lines += ["", f"### {title}", ""] + _table(items)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True, help="T2TahoeFixup checkout to check")
    ap.add_argument("--baseline", type=Path, help="Optional base checkout; problems already there are reported separately")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--summary", type=Path)
    args = ap.parse_args()

    current = run_tree(args.root.resolve())
    result = {"fatal": current["fatal"], "new": [], "known": []}
    if not current["fatal"]:
        known_keys: set[tuple[str, str, str]] = set()
        if args.baseline:
            base = run_tree(args.baseline.resolve())
            if base["fatal"]:
                print(f"baseline check failed ({base['fatal']}) - treating all problems as new")
            else:
                known_keys = {_key(p) for p in base["problems"]}
        result["new"] = [p for p in current["problems"] if _key(p) not in known_keys]
        result["known"] = [p for p in current["problems"] if _key(p) in known_keys]

    if result["fatal"]:
        print(f"::error::{result['fatal']}")
    for p in result["new"]:
        print(f"PROBLEM [{p['rule']}] {p['subject']}: {p['message']}")
    for p in result["known"]:
        print(f"already on base [{p['rule']}] {p['subject']}: {p['message']}")
    if not result["fatal"] and not result["new"]:
        print("OK - no new panic risks")

    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result)

    if result["fatal"]:
        return 2
    return 1 if result["new"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
