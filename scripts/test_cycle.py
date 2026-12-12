#!/usr/bin/env python3
"""Render, synchronize, and gate T2TahoeFixup RC hardware test cycles."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DROPPED_MODELS: list[tuple[str, str, str, str]] = [
    ("MacBookPro15,1", "Mac-937A206F2EE63C01", "j680ap", "0x0B"),
    ("MacBookPro15,2", "Mac-827FB448E656EC26", "j132ap", "0x0C"),
    ("MacBookPro15,3", "Mac-1E7E29AD0135F9BC", "j780ap", "0x07"),
    ("MacBookPro15,4", "Mac-53FDB3D8DB8CA971", "j213ap", "0x18"),
    ("MacBookPro16,3", "Mac-E7203C0F68AA0004", "j223ap", "0x3B"),
    ("iMacPro1,1", "Mac-7BA5B2D9E42DDD94", "j137ap", "0x0A"),
    ("MacBookAir8,1", "Mac-827FAC58A8FDFA22", "j140kap", "0x17"),
    ("MacBookAir8,2", "Mac-226CB3C6A851A671", "j140aap", "0x37"),
    ("MacBookAir9,1", "Mac-0CFF9C7C2B63DF8D", "j230kap", "0x3F"),
    ("Macmini8,1", "Mac-7BA5B2DFE22DDD8C", "j174ap", "0x0E"),
]

DROPPED_MODEL_SET = {m[0] for m in DROPPED_MODELS}
NATIVE_ROW_KEY = "Native Tahoe T2"
IGNORED_LABELS = {"invalid", "duplicate", "wontfix"}

CYCLE_META_RE = re.compile(r"<!--\s*t2fixup-cycle-meta:(\{.*?\})\s*-->")
CYCLE_TITLE_RE = re.compile(r"^Test Cycle:\s*(v[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+)\s*$")
TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9A-Za-z.-]+)?$")
BASELINE_BLOCK_RE = re.compile(
    r"<!--\s*t2fixup-baseline:start\s*-->(.*?)<!--\s*t2fixup-baseline:end\s*-->",
    re.DOTALL,
)
JSON_FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)


def sanitize_md(text: str, max_len: int = 80) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", text or "").strip()
    cleaned = cleaned.replace("|", "/").replace("`", "'").replace("<", "").replace(">", "")
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def base_version_from_tag(tag: str) -> str:
    m = TAG_RE.match(tag.strip())
    return m.group(1) if m else ""


def parse_form_sections(body: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current_key: str | None = None
    buf: list[str] = []
    for line in (body or "").splitlines():
        if line.startswith("### "):
            if current_key is not None:
                sections[current_key] = "\n".join(buf).strip()
            current_key = line[4:].strip().lower()
            buf = []
        elif current_key is not None:
            buf.append(line)
    if current_key is not None:
        sections[current_key] = "\n".join(buf).strip()
    return sections


def extract_baseline_json(body: str) -> dict[str, Any] | None:
    if not body:
        return None
    search_region = body
    block = BASELINE_BLOCK_RE.search(body)
    if block:
        search_region = block.group(1)
    for m in JSON_FENCE_RE.finditer(search_region):
        try:
            obj = json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("schema") == 1 and isinstance(obj.get("checks"), dict):
            return obj
    return None


def normalize_model(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    if "native" in text.lower() or "dormancy" in text.lower():
        return NATIVE_ROW_KEY
    for model, _, _, _ in DROPPED_MODELS:
        if text == model or text.startswith(model + " ") or text.startswith(model + "("):
            return model
    for model, _, _, _ in DROPPED_MODELS:
        if model.lower() in text.lower():
            return model
    return sanitize_md(text, 40)


def normalize_result(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "fail" in text:
        return "FAIL"
    if "workaround" in text:
        return "PASS_WITH_WORKAROUND"
    if "pass" in text:
        return "PASS"
    return ""


@dataclass
class ParsedReport:
    number: int
    state: str
    labels: set[str]
    cycle_tag: str
    model: str
    form_result: str
    effective_verdict: str
    verified: bool
    ignored: bool
    kext_version: str = ""
    boot_args: str = ""
    checks: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def parse_report_issue(issue: dict[str, Any]) -> ParsedReport:
    number = int(issue.get("number", 0))
    state = str(issue.get("state", "open")).lower()
    raw_labels = issue.get("labels") or []
    labels = {
        str(lbl["name"] if isinstance(lbl, dict) else lbl).strip().lower()
        for lbl in raw_labels
    }
    body = str(issue.get("body") or "")
    sections = parse_form_sections(body)
    baseline = extract_baseline_json(body)

    raw_tag = sections.get("test cycle tag", "").splitlines()[0].strip() if sections.get("test cycle tag") else ""
    raw_tag = raw_tag.strip("` ")
    if not raw_tag and baseline:
        raw_tag = str(baseline.get("cycle_tag") or "").strip()

    raw_model = sections.get("mac model", "").splitlines()[0].strip() if sections.get("mac model") else ""
    model = normalize_model(raw_model)
    if not model and baseline:
        if baseline.get("host_class") == "native_t2":
            model = NATIVE_ROW_KEY
        else:
            model = normalize_model(str(baseline.get("model") or ""))

    form_result = normalize_result(sections.get("result", ""))
    baseline_verdict = normalize_result(str(baseline.get("verdict") or "")) if baseline else ""

    warnings: list[str] = []
    effective = form_result or baseline_verdict or "FAIL"
    if form_result in ("PASS", "PASS_WITH_WORKAROUND") and baseline_verdict == "FAIL":
        effective = "FAIL"
        warnings.append("Form marked PASS but baseline JSON reported FAIL")
    elif form_result == "PASS" and baseline_verdict == "PASS_WITH_WORKAROUND":
        effective = "PASS_WITH_WORKAROUND"

    kext_version = ""
    boot_args = ""
    checks: dict[str, str] = {}
    if baseline:
        kext_version = str(baseline.get("kext_version") or "").strip()
        boot_args = sanitize_md(str(baseline.get("boot_args") or ""), 48)
        for cid, info in (baseline.get("checks") or {}).items():
            if isinstance(info, dict):
                checks[str(cid)] = str(info.get("status") or "").upper()
        expected_base = base_version_from_tag(raw_tag)
        if expected_base and kext_version and kext_version != expected_base:
            warnings.append(f"Loaded kext {kext_version} != cycle version {expected_base}")
    else:
        warnings.append("Missing structured baseline JSON block")

    verified = "verified-report" in labels
    ignored = bool(labels & IGNORED_LABELS)

    return ParsedReport(
        number=number,
        state=state,
        labels=labels,
        cycle_tag=raw_tag,
        model=model,
        form_result=form_result,
        effective_verdict=effective,
        verified=verified,
        ignored=ignored,
        kext_version=kext_version,
        boot_args=boot_args,
        checks=checks,
        warnings=warnings,
    )


def has_version_mismatch(report: ParsedReport, expected_version: str) -> bool:
    if not expected_version or not report.kext_version:
        return False
    return report.kext_version != expected_version


def is_verified_pass(report: ParsedReport, expected_version: str) -> bool:
    if report.ignored or not report.verified:
        return False
    if report.effective_verdict not in ("PASS", "PASS_WITH_WORKAROUND"):
        return False
    if has_version_mismatch(report, expected_version):
        return False
    return True


def is_open_fail(report: ParsedReport) -> bool:
    return (not report.ignored) and report.state == "open" and report.effective_verdict == "FAIL"


def summarize_model_reports(
    reports: list[ParsedReport], expected_version: str
) -> tuple[str, ParsedReport | None]:
    active = [r for r in reports if not r.ignored]
    if not active:
        return "Untested", None

    open_fails = sorted((r for r in active if is_open_fail(r)), key=lambda r: r.number, reverse=True)
    if open_fails:
        return "FAIL", open_fails[0]

    v_passes = sorted(
        (r for r in active if is_verified_pass(r, expected_version)),
        key=lambda r: (r.effective_verdict == "PASS", r.number),
        reverse=True,
    )
    if v_passes:
        best = v_passes[0]
        label = "Verified PASS" if best.effective_verdict == "PASS" else "Verified PASS (workaround)"
        return label, best

    r_passes = sorted(
        (r for r in active if r.effective_verdict in ("PASS", "PASS_WITH_WORKAROUND")),
        key=lambda r: (r.effective_verdict == "PASS", r.number),
        reverse=True,
    )
    if r_passes:
        best = r_passes[0]
        if has_version_mismatch(best, expected_version):
            return "Version mismatch", best
        label = "Reported PASS" if best.effective_verdict == "PASS" else "Reported PASS (workaround)"
        return label, best

    closed_fails = sorted((r for r in active if r.effective_verdict == "FAIL"), key=lambda r: r.number, reverse=True)
    if closed_fails:
        return "Resolved FAIL", closed_fails[0]

    return "Untested", None


def format_checks_cell(report: ParsedReport | None) -> str:
    if not report or not report.checks:
        return "-"
    keys = [
        ("board", "native_board_id"),
        ("SEP", "hardware_sep"),
        ("NVRAM", "nvram_hygiene"),
        ("scope", "scoped_spoof_isolation"),
    ]
    parts = [f"{label}:{report.checks.get(cid, '?')}" for label, cid in keys]
    return " ".join(parts)


def evaluate_cycle(
    version: str, reports: list[ParsedReport], min_verified: int
) -> dict[str, Any]:
    by_model: dict[str, list[ParsedReport]] = {m[0]: [] for m in DROPPED_MODELS}
    by_model[NATIVE_ROW_KEY] = []
    unmatched: list[ParsedReport] = []

    for r in reports:
        if r.ignored:
            continue
        if r.model in by_model:
            by_model[r.model].append(r)
        else:
            unmatched.append(r)

    verified_models: list[str] = []
    reported_only_models: list[str] = []
    open_fail_issues: list[int] = []

    for model, _, _, _ in DROPPED_MODELS:
        status, chosen = summarize_model_reports(by_model[model], version)
        if status.startswith("Verified PASS"):
            verified_models.append(model)
        elif status.startswith("Reported PASS"):
            reported_only_models.append(model)
        elif status == "FAIL" and chosen is not None:
            open_fail_issues.append(chosen.number)

    native_status, native_chosen = summarize_model_reports(by_model[NATIVE_ROW_KEY], version)
    if native_status == "FAIL" and native_chosen is not None:
        open_fail_issues.append(native_chosen.number)
    for r in unmatched:
        if is_open_fail(r):
            open_fail_issues.append(r.number)

    open_fail_issues = sorted(set(open_fail_issues))
    ready = len(verified_models) >= min_verified and len(open_fail_issues) == 0

    return {
        "by_model": by_model,
        "unmatched": unmatched,
        "verified_models": verified_models,
        "reported_only_models": reported_only_models,
        "open_fail_issues": open_fail_issues,
        "native_status": native_status,
        "min_verified": min_verified,
        "ready": ready,
    }


def parse_cycle_meta(issue: dict[str, Any]) -> dict[str, Any] | None:
    body = str(issue.get("body") or "")
    m = CYCLE_META_RE.search(body)
    if m:
        try:
            meta = json.loads(m.group(1))
            if isinstance(meta, dict) and meta.get("tag"):
                return meta
        except json.JSONDecodeError:
            pass
    title = str(issue.get("title") or "").strip()
    tm = CYCLE_TITLE_RE.match(title)
    if tm:
        tag = tm.group(1)
        return {"tag": tag, "version": base_version_from_tag(tag), "min_verified": 2}
    return None


def render_cycle_body(
    tag: str,
    version: str,
    repo: str,
    reports: list[ParsedReport],
    min_verified: int,
    checksums_text: str = "",
) -> str:
    ev = evaluate_cycle(version, reports, min_verified)
    meta_json = json.dumps(
        {"tag": tag, "version": version, "min_verified": min_verified},
        separators=(",", ":"),
    )

    if ev["open_fail_issues"]:
        blocker_refs = ", ".join(f"#{n}" for n in ev["open_fail_issues"])
        status_line = (
            f"**Status: HOLD** — {len(ev['verified_models'])}/{len(DROPPED_MODELS)} dropped models verified "
            f"(minimum {min_verified}), open failure report(s): {blocker_refs}."
        )
    elif ev["ready"]:
        status_line = (
            f"**Status: READY** — {len(ev['verified_models'])}/{len(DROPPED_MODELS)} dropped models verified "
            f"(minimum {min_verified}), 0 open failures. Native T2 dormancy: `{ev['native_status']}`."
        )
    else:
        status_line = (
            f"**Status: PENDING** — {len(ev['verified_models'])}/{len(DROPPED_MODELS)} dropped models verified "
            f"(minimum {min_verified} required; {len(ev['reported_only_models'])} unverified PASS awaiting "
            f"`verified-report` label), 0 open failures. Native T2 dormancy: `{ev['native_status']}`."
        )

    dl_base = f"https://github.com/{repo}/releases/download/{tag}"
    report_url = f"https://github.com/{repo}/issues/new?template=hardware_test_report.yml"
    release_url = f"https://github.com/{repo}/releases/tag/{tag}"

    lines = [
        f"<!-- t2fixup-cycle-meta:{meta_json} -->",
        f"Hardware test cycle for `{tag}` (kext version `{version}`).",
        "",
        status_line,
        "",
        "## Test Build & Baseline Verification",
        "",
        f"Prerelease assets: [{tag}]({release_url}) | [TESTING.md](https://github.com/{repo}/blob/main/TESTING.md) | [Submit Hardware Test Report]({report_url})",
        "",
        "Download and verify the baseline script on a booted Tahoe test system (read-only; never reads serials, MLB, ROM, UUIDs, or `ApECID`):",
        "",
        "```sh",
        f"curl -fsSLO {dl_base}/Verify-T2TahoeFixup-Baseline.command",
        f"curl -fsSLO {dl_base}/SHA256SUMS.txt",
        "grep Verify-T2TahoeFixup-Baseline.command SHA256SUMS.txt | shasum -a 256 -c -",
        f"zsh ./Verify-T2TahoeFixup-Baseline.command --tag {tag}",
        "```",
        "",
        "Paste the output block into a new [Hardware Test Report](" + report_url + ") issue with Test Cycle Tag `" + tag + "`. "
        "This table updates automatically; maintainers add the `verified-report` label after review to count a `PASS` toward the stable release gate.",
        "",
    ]

    if checksums_text.strip():
        lines.extend(
            [
                "<details>",
                "<summary>Release Asset SHA-256 Checksums</summary>",
                "",
                "```text",
                checksums_text.strip(),
                "```",
                "",
                "</details>",
                "",
            ]
        )

    lines.extend(
        [
            "## Hardware Baseline Matrix",
            "",
            "| Model | Board ID / Bridge | Status | Key Checks | Boot Args | Report |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )

    for model, board_id, bridge, ap_board in DROPPED_MODELS:
        st, chosen = summarize_model_reports(ev["by_model"][model], version)
        checks_cell = format_checks_cell(chosen)
        args_cell = f"`{chosen.boot_args}`" if (chosen and chosen.boot_args) else "-"
        issue_cell = f"#{chosen.number}" if chosen else "-"
        lines.append(
            f"| `{model}` | `{board_id}` / `{bridge}` (`{ap_board}`) | {st} | {checks_cell} | {args_cell} | {issue_cell} |"
        )

    n_st, n_chosen = summarize_model_reports(ev["by_model"][NATIVE_ROW_KEY], version)
    n_checks = format_checks_cell(n_chosen)
    n_args = f"`{n_chosen.boot_args}`" if (n_chosen and n_chosen.boot_args) else "-"
    n_issue = f"#{n_chosen.number}" if n_chosen else "-"
    lines.append(
        f"| `{NATIVE_ROW_KEY}` | Dormancy check (2019-2020 native T2) | {n_st} | {n_checks} | {n_args} | {n_issue} |"
    )

    note_lines: list[str] = []
    for r in sorted(reports, key=lambda x: x.number):
        if r.ignored:
            continue
        if r.warnings:
            note_lines.append(f"- #{r.number} (`{r.model or 'unknown'}`): {'; '.join(r.warnings)}")
    if note_lines:
        lines.extend(["", "## Report Notes", ""])
        lines.extend(note_lines)

    lines.append("")
    return "\n".join(lines)


def preserve_checksums_block(existing_body: str) -> str:
    m = re.search(
        r"<summary>Release Asset SHA-256 Checksums</summary>\s*```text\s*(.*?)\s*```",
        existing_body or "",
        re.DOTALL,
    )
    return m.group(1).strip() if m else ""


def cmd_render_issue(args: argparse.Namespace) -> int:
    reports_raw = json.loads(args.reports_json.read_text(encoding="utf-8")) if args.reports_json else []
    parsed = [
        r
        for r in (parse_report_issue(item) for item in reports_raw)
        if r.cycle_tag == args.tag
    ]
    checksums_text = args.checksums.read_text(encoding="utf-8") if (args.checksums and args.checksums.is_file()) else ""
    body = render_cycle_body(
        tag=args.tag,
        version=args.version,
        repo=args.repo,
        reports=parsed,
        min_verified=args.min_verified,
        checksums_text=checksums_text,
    )
    if args.out:
        args.out.write_text(body, encoding="utf-8")
    else:
        sys.stdout.write(body)
    return 0


def cmd_sync_cycles(args: argparse.Namespace) -> int:
    cycles_raw = json.loads(args.cycles_json.read_text(encoding="utf-8"))
    reports_raw = json.loads(args.reports_json.read_text(encoding="utf-8"))
    parsed_reports = [parse_report_issue(item) for item in reports_raw]

    updates: list[dict[str, Any]] = []
    summary_lines = ["## Test Cycle Matrix Sync", ""]

    for issue in cycles_raw:
        if "pull_request" in issue:
            continue
        meta = parse_cycle_meta(issue)
        if not meta:
            continue
        tag = str(meta["tag"])
        if args.tag and tag != args.tag:
            continue
        version = str(meta.get("version") or base_version_from_tag(tag))
        min_verified = int(meta.get("min_verified") or 2)
        matching = [r for r in parsed_reports if r.cycle_tag == tag]
        existing_body = str(issue.get("body") or "")
        checksums_text = preserve_checksums_block(existing_body)
        new_body = render_cycle_body(
            tag=tag,
            version=version,
            repo=args.repo,
            reports=matching,
            min_verified=min_verified,
            checksums_text=checksums_text,
        )
        changed = new_body.strip() != existing_body.strip()
        ev = evaluate_cycle(version, matching, min_verified)
        updates.append(
            {
                "number": int(issue["number"]),
                "tag": tag,
                "changed": changed,
                "ready": ev["ready"],
                "verified_count": len(ev["verified_models"]),
                "open_fails": ev["open_fail_issues"],
                "body": new_body,
            }
        )
        state_word = "updated" if changed else "unchanged"
        summary_lines.append(
            f"- `Test Cycle: {tag}` (#{issue['number']}): {state_word} "
            f"({len(ev['verified_models'])}/{len(DROPPED_MODELS)} verified, {len(ev['open_fail_issues'])} open FAIL)"
        )

    args.plan_out.write_text(json.dumps(updates, indent=2) + "\n", encoding="utf-8")
    if args.summary:
        if len(summary_lines) == 2:
            summary_lines.append("- No matching open `test-cycle` issues found.")
        summary_lines.append("")
        with args.summary.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(summary_lines))
    return 0


def cmd_check_gate(args: argparse.Namespace) -> int:
    cycles_raw = json.loads(args.cycles_json.read_text(encoding="utf-8"))
    reports_raw = json.loads(args.reports_json.read_text(encoding="utf-8"))

    matching_tags: list[str] = []
    for issue in cycles_raw:
        if "pull_request" in issue:
            continue
        meta = parse_cycle_meta(issue)
        if not meta:
            continue
        tag = str(meta["tag"])
        ver = str(meta.get("version") or base_version_from_tag(tag))
        if ver == args.version:
            matching_tags.append(tag)

    parsed_reports = [parse_report_issue(item) for item in reports_raw]
    matching_reports = [
        r
        for r in parsed_reports
        if r.cycle_tag in matching_tags or base_version_from_tag(r.cycle_tag) == args.version
    ]
    ev = evaluate_cycle(args.version, matching_reports, args.min_verified)

    status = "PASS" if ev["ready"] else ("OVERRIDDEN" if args.skip else "BLOCKED")
    lines = [
        f"## Hardware Test Cycle Gate (`v{args.version}`)",
        "",
        f"- **Gate Status**: `{status}`",
        f"- **Matching Test Cycles**: {', '.join(f'`{t}`' for t in sorted(set(matching_tags))) or '(none)'}",
        f"- **Verified Dropped T2 Models**: {len(ev['verified_models'])}/{len(DROPPED_MODELS)} "
        f"(minimum required: {args.min_verified}) — {', '.join(ev['verified_models']) or 'none'}",
        f"- **Unverified PASS Reports**: {len(ev['reported_only_models'])}",
        f"- **Open FAIL Reports**: {', '.join(f'#{n}' for n in ev['open_fail_issues']) or 'none'}",
        f"- **Native Tahoe T2 Dormancy**: `{ev['native_status']}`",
        "",
    ]

    if args.summary:
        with args.summary.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

    print("\n".join(lines))

    if ev["ready"]:
        return 0
    if args.skip:
        print("::warning::Hardware test-cycle gate overridden via skip_test_gate=true.")
        return 0

    print(
        f"::error::Stable release v{args.version} blocked by hardware test-cycle gate: "
        f"verified={len(ev['verified_models'])} (need >={args.min_verified}), "
        f"open_fails={ev['open_fail_issues']}. Publish an RC via test-cycle.yml or dispatch release.yml with skip_test_gate=true."
    )
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage T2TahoeFixup RC hardware test cycles.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_render = sub.add_parser("render-issue", help="Render a Test Cycle tracking issue body.")
    p_render.add_argument("--tag", required=True)
    p_render.add_argument("--version", required=True)
    p_render.add_argument("--repo", required=True)
    p_render.add_argument("--min-verified", type=int, default=2)
    p_render.add_argument("--reports-json", type=Path, default=None)
    p_render.add_argument("--checksums", type=Path, default=None)
    p_render.add_argument("--out", type=Path, default=None)
    p_render.set_defaults(func=cmd_render_issue)

    p_sync = sub.add_parser("sync-cycles", help="Re-render matching Test Cycle issues from report issues.")
    p_sync.add_argument("--repo", required=True)
    p_sync.add_argument("--cycles-json", type=Path, required=True)
    p_sync.add_argument("--reports-json", type=Path, required=True)
    p_sync.add_argument("--plan-out", type=Path, required=True)
    p_sync.add_argument("--tag", default="")
    p_sync.add_argument("--summary", type=Path, default=None)
    p_sync.set_defaults(func=cmd_sync_cycles)

    p_gate = sub.add_parser("check-gate", help="Evaluate the soft hardware test-cycle release gate.")
    p_gate.add_argument("--version", required=True)
    p_gate.add_argument("--cycles-json", type=Path, required=True)
    p_gate.add_argument("--reports-json", type=Path, required=True)
    p_gate.add_argument("--min-verified", type=int, default=2)
    p_gate.add_argument("--skip", action="store_true")
    p_gate.add_argument("--summary", type=Path, default=None)
    p_gate.set_defaults(func=cmd_check_gate)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
