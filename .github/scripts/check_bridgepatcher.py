#!/usr/bin/env python3
"""
check_bridgepatcher.py: check T2TahoeFixup's model lists and boot-args against
BridgePatcher's model data and code.

The same check runs in BridgePatcher against the kext it bundles
(.github/workflows/t2tahoefixup-check.yml there). It reads the built binary;
this one reads src/ here, so a problem is caught before a release ships it.

T2TahoeFixup only turns its installer hooks on for boards in its own "dropped"
list. The Mac mini 2018 (Mac-7BA5B2DFE22DDD8C) and the MacBook Air 2020
(Mac-0CFF9C7C2B63DF8D) were missing from that list in 1.0.24, although the
bridge-model list had them: the Tahoe installer stalled at the Apple logo unless
-t2tahoeforce was set.

Nothing of either tree is built. src/ is only read as text. BridgePatcher's
datasets (smbios_data, model_array, os_data) are imported with every other
BridgePatcher module replaced by an inert stub; its other code is only tokenized.

Rules:
  source-unreadable      the lists below can be found in src/
  dropped-board-id       every T2 Mac macOS Tahoe doesn't support has its board
                         ID in kDroppedBoardIds
  dropped-bridge-model   ... its bridge model (<SecureBootModel>ap) in
                         kDroppedBoardModels
  manifest-identity      ... and its bridge model in kDroppedT2Identities
                         (BuildManifest.plist cloning)
  misplaced-board-id     no Mac macOS Tahoe supports is in kDroppedBoardIds
  misplaced-bridge-model no Mac macOS Tahoe supports is in kDroppedBoardModels or
                         kDroppedT2Identities
  native-model           kNativeTahoeModels lists exactly the T2 Macs macOS Tahoe
                         supports, each with its own board ID (a genuine one that's
                         missing doesn't stay dormant)
  default-target         kDefaultSpoofModel, kDefaultBoardId and
                         kDefaultBridgeModel belong to the same Tahoe-supported Mac
  unknown-board-id       every board ID in src/ belongs to a Mac in
                         datasets/smbios_data.py (a typo makes the entry useless)
  readme-model           the README's "Supported Dropped T2 Models" list matches
                         BridgePatcher's dropped T2 Macs
  unknown-boot-arg       every T2TahoeFixup boot-arg BridgePatcher's code uses
                         (-t2..., t2tahoe-...) exists in src/

Usage:
  check_bridgepatcher.py --root DIR --bridgepatcher DIR [--baseline DIR]
                         [--json OUT] [--summary OUT.md] [--issue-body OUT.md]

Exit code: 0 = OK, 1 = problems (new ones, if --baseline is given),
           2 = the check itself could not run against --root.
"""

import argparse
import io
import json
import re
import sys
import tokenize
import types
from pathlib import Path

BOARD_ID_RE = re.compile(r"Mac-[0-9A-F]{16}")
BOOT_ARG_RE = re.compile(r"(?<![\w-])(-t2[a-z0-9]+|t2tahoe-[a-z0-9]+)(?![\w-])")
STRING_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
PACKAGES = ("bridgepatcher", "opencore_legacy_patcher")  # branding: legacy - package name before the rename
README_SECTION = "Supported Dropped T2 Models"
BP_URL = "https://github.com/bridgepatcher/BridgePatcher"


class SourceError(Exception):
    pass


# ----------------------------------------------------------------------------
# T2TahoeFixup source
# ----------------------------------------------------------------------------

def _strip_comments(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i:end + 1])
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


def _array_body(text: str, name: str, file: str) -> str:
    match = re.search(rf"\b{name}\s*\[[^\]]*\]\s*=\s*\{{(.*?)\}}\s*;", text, re.DOTALL)
    if not match:
        raise SourceError(f"couldn't find {name}[] in {file}")
    return match.group(1)


def _constant(text: str, name: str, file: str) -> str:
    match = re.search(rf"\b{name}\s*=\s*\"([^\"]*)\"\s*;", text)
    if not match:
        raise SourceError(f"couldn't find {name} in {file}")
    return match.group(1)


def read_kext(root: Path) -> dict:
    src = root / "src"
    texts = {}
    for path in sorted(src.glob("*")):
        if path.suffix in (".c", ".cpp", ".hpp", ".h"):
            texts[path.name] = _strip_comments(path.read_text(encoding="utf-8"))
    for needed in ("t2_config.cpp", "t2_config.hpp", "t2_manifest.cpp"):
        if needed not in texts:
            raise SourceError(f"src/{needed} doesn't exist")

    config, header, manifest = texts["t2_config.cpp"], texts["t2_config.hpp"], texts["t2_manifest.cpp"]
    kext = {
        "dropped_ids": STRING_RE.findall(_array_body(config, "kDroppedBoardIds", "src/t2_config.cpp")),
        "dropped_models": STRING_RE.findall(_array_body(config, "kDroppedBoardModels", "src/t2_config.cpp")),
        "native": re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\}',
                             _array_body(config, "kNativeTahoeModels", "src/t2_config.cpp")),
        "manifest_models": re.findall(r'\{\s*"([^"]+)"\s*,',
                                      _array_body(manifest, "kDroppedT2Identities", "src/t2_manifest.cpp")),
        "default_model": _constant(header, "kDefaultSpoofModel", "src/t2_config.hpp"),
        "default_board": _constant(header, "kDefaultBoardId", "src/t2_config.hpp"),
        "default_bridge": _constant(header, "kDefaultBridgeModel", "src/t2_config.hpp"),
        "board_ids": {},
        "strings": set(),
    }
    for name, value in (("kDroppedBoardIds", kext["dropped_ids"]), ("kDroppedBoardModels", kext["dropped_models"]),
                        ("kNativeTahoeModels", kext["native"]), ("kDroppedT2Identities", kext["manifest_models"])):
        if not value:
            raise SourceError(f"{name} is empty or its layout changed - update this check")
    for file, text in texts.items():
        for literal in STRING_RE.findall(text):
            kext["strings"].add(literal)
            for board in BOARD_ID_RE.findall(literal):
                kext["board_ids"].setdefault(board, f"src/{file}")

    readme = root / "README.md"
    kext["readme"] = None
    if readme.is_file():
        section = re.search(rf"^##\s+{re.escape(README_SECTION)}\s*$(.*?)(?=^##\s)",
                            readme.read_text(encoding="utf-8") + "\n## end\n", re.MULTILINE | re.DOTALL)
        if section:
            kext["readme"] = re.findall(r"^\s*[-*]\s+`([^`]+)`\s*\(`(Mac-[0-9A-F]{16})`\s*/\s*`([a-z0-9]+)`\)",
                                        section.group(1), re.MULTILINE)
    return kext


# ----------------------------------------------------------------------------
# BridgePatcher
# ----------------------------------------------------------------------------

def _package_dir(bp_root: Path) -> Path:
    for name in PACKAGES:
        if (bp_root / name / "datasets" / "smbios_data.py").is_file():
            return bp_root / name
    raise SourceError(f"{bp_root} has no {PACKAGES[0]}/datasets/smbios_data.py - is it a BridgePatcher checkout?")


def read_bridgepatcher(bp_root: Path) -> dict:
    """Import only the datasets; every other BridgePatcher module is an inert stub."""
    import importlib.abc
    import importlib.machinery
    from unittest import mock

    package_dir = _package_dir(bp_root)
    alias = "_bp_check"

    class _Stubs(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def find_spec(self, name, path=None, target=None):
            if name.startswith(alias + ".") and not name.startswith(alias + ".datasets"):
                return importlib.machinery.ModuleSpec(name, self, is_package=True)
            return None

        def create_module(self, spec):
            module = mock.MagicMock()
            module.__path__ = []
            module.__spec__ = spec
            return module

        def exec_module(self, module):
            pass

    finder = _Stubs()
    package = types.ModuleType(alias)
    package.__path__ = [str(package_dir)]
    sys.modules[alias] = package
    sys.meta_path.insert(0, finder)
    try:
        import importlib
        smbios = importlib.import_module(f"{alias}.datasets.smbios_data").smbios_dictionary
        t2_macs = list(importlib.import_module(f"{alias}.datasets.model_array").T2Macs)
        tahoe = int(importlib.import_module(f"{alias}.datasets.os_data").os_data.tahoe)
    except Exception as error:  # noqa: BLE001 - anything here means the datasets can't be read
        raise SourceError(f"importing BridgePatcher's datasets failed: {type(error).__name__}: {error}") from error
    finally:
        sys.meta_path.remove(finder)
        for name in [n for n in sys.modules if n == alias or n.startswith(alias + ".")]:
            del sys.modules[name]

    models = {}
    for model in t2_macs:
        data = smbios.get(model) or {}
        if "Board ID" not in data or "Max OS Supported" not in data:
            continue
        models[model] = {
            "board": data["Board ID"],
            "bridge": f"{data['SecureBootModel']}ap".lower() if data.get("SecureBootModel") else None,
            "dropped": int(data["Max OS Supported"]) < tahoe,
        }
    if not models:
        raise SourceError("BridgePatcher's model_array.T2Macs is empty or has no model data")

    board_to_model = {v["Board ID"]: m for m, v in smbios.items() if isinstance(v, dict) and "Board ID" in v}

    boot_args = {}
    for path in sorted(package_dir.rglob("*.py")):
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline))
        except (tokenize.TokenError, SyntaxError, UnicodeDecodeError):
            continue
        string_types = {tokenize.STRING} | ({tokenize.FSTRING_MIDDLE} if hasattr(tokenize, "FSTRING_MIDDLE") else set())
        for token in tokens:
            if token.type in string_types:
                for arg in BOOT_ARG_RE.findall(token.string):
                    boot_args.setdefault(arg, f"{path.relative_to(bp_root).as_posix()}:{token.start[0]}")
    return {"models": models, "board_to_model": board_to_model, "boot_args": boot_args}


# ----------------------------------------------------------------------------
# Rules
# ----------------------------------------------------------------------------

def check(kext: dict, bp: dict) -> list:
    problems = []

    def report(rule, subject, message):
        problems.append({"rule": rule, "subject": subject, "message": message})

    dropped_ids, dropped_models = set(kext["dropped_ids"]), set(kext["dropped_models"])
    manifest_models = set(kext["manifest_models"])
    native = dict(kext["native"])

    for model, data in sorted(bp["models"].items()):
        where = f"{model} ({data['board']})"
        bridge = data["bridge"]
        if data["dropped"]:
            if data["board"] not in dropped_ids:
                report("dropped-board-id", where, f"{model} isn't supported by macOS Tahoe, but its board ID is missing from "
                                                  "kDroppedBoardIds - T2TahoeFixup stays dormant and the installer stalls "
                                                  "unless -t2tahoeforce is set")
            if bridge and bridge not in dropped_models:
                report("dropped-bridge-model", where, f"{model}'s bridge model {bridge} is missing from kDroppedBoardModels")
            if bridge and bridge not in manifest_models:
                report("manifest-identity", where, f"{model}'s bridge model {bridge} is missing from kDroppedT2Identities - "
                                                   "BuildManifest.plist gets no identity for it")
            if model in native:
                report("native-model", where, f"{model} isn't supported by macOS Tahoe, but kNativeTahoeModels lists it - "
                                              "T2TahoeFixup stays dormant on it")
        else:
            if data["board"] in dropped_ids:
                report("misplaced-board-id", where, f"{model} is supported by macOS Tahoe, but kDroppedBoardIds lists it")
            if bridge and bridge in dropped_models:
                report("misplaced-bridge-model", where, f"{model} is supported by macOS Tahoe, but kDroppedBoardModels lists {bridge}")
            if bridge and bridge in manifest_models:
                report("misplaced-bridge-model", where, f"{model} is supported by macOS Tahoe, but kDroppedT2Identities lists {bridge}")
            if model not in native:
                report("native-model", where, f"{model} is supported by macOS Tahoe, but kNativeTahoeModels doesn't list it - "
                                              "T2TahoeFixup doesn't stay dormant on a genuine one")
            elif native[model] != data["board"]:
                report("native-model", where, f"kNativeTahoeModels lists {model} with {native[model]}, its board ID is {data['board']}")

    for model, board in sorted(native.items()):
        if model not in bp["models"]:
            report("native-model", f"{model} ({board})", f"kNativeTahoeModels lists {model}, which isn't a T2 Mac in "
                                                         "BridgePatcher's model_array.T2Macs")

    target = bp["models"].get(kext["default_model"])
    where = f"{kext['default_model']} ({kext['default_board']}, {kext['default_bridge']})"
    if not target or target["dropped"]:
        report("default-target", where, f"kDefaultSpoofModel {kext['default_model']} isn't a T2 Mac macOS Tahoe supports")
    else:
        if target["board"] != kext["default_board"]:
            report("default-target", where, f"kDefaultBoardId is {kext['default_board']}, "
                                            f"{kext['default_model']}'s board ID is {target['board']}")
        if target["bridge"] and target["bridge"] != kext["default_bridge"]:
            report("default-target", where, f"kDefaultBridgeModel is {kext['default_bridge']}, "
                                            f"{kext['default_model']}'s bridge model is {target['bridge']}")

    for board, file in sorted(kext["board_ids"].items()):
        if board not in bp["board_to_model"]:
            report("unknown-board-id", board, f"{file} contains {board}, which is no Mac's board ID in "
                                              "datasets/smbios_data.py - a typo makes the entry useless")

    if kext["readme"] is not None:
        expected = {(m, d["board"], d["bridge"]) for m, d in bp["models"].items() if d["dropped"]}
        listed = set(kext["readme"])
        for entry in sorted(expected - listed):
            report("readme-model", entry[0], f"README.md's \"{README_SECTION}\" doesn't list "
                                             f"`{entry[0]}` (`{entry[1]}` / `{entry[2]}`)")
        for entry in sorted(listed - expected):
            report("readme-model", entry[0], f"README.md's \"{README_SECTION}\" lists `{entry[0]}` (`{entry[1]}` / "
                                             f"`{entry[2]}`), which isn't a dropped T2 Mac with that data in BridgePatcher")
    else:
        report("readme-model", "README.md", f"couldn't find the \"{README_SECTION}\" list in README.md")

    for arg, where_used in sorted(bp["boot_args"].items()):
        if arg not in kext["strings"]:
            report("unknown-boot-arg", arg, f"BridgePatcher uses {arg} ({where_used}), but T2TahoeFixup doesn't know "
                                            "that boot-arg - it does nothing")
    return problems


def run_tree(root: Path, bp: dict) -> dict:
    try:
        kext = read_kext(root)
    except (SourceError, OSError) as error:
        return {"fatal": f"reading {root.name}/src failed: {error}", "problems": []}
    return {"fatal": None, "problems": check(kext, bp)}


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------

def _key(p):
    return (p["rule"], p["subject"], p["message"])


def _table(items):
    def cell(s):
        return str(s).replace("|", "\\|").replace("\n", " ")
    return ["| Rule | Where | Problem |", "|---|---|---|"] + \
           [f"| `{cell(p['rule'])}` | `{cell(p['subject'])}` | {cell(p['message'])} |" for p in items[:200]]


def write_summary(path: str, result: dict) -> None:
    lines = ["## BridgePatcher compatibility check", "",
             f"Checked against [BridgePatcher]({BP_URL}) at `{result['bridgepatcher_ref']}`.", ""]
    if result["fatal"]:
        lines.append(f"❌ The check could not run: `{result['fatal']}`")
    elif result["new"]:
        lines.append(f"❌ {len(result['new'])} problem(s)")
    else:
        lines.append("✅ T2TahoeFixup covers every T2 Mac BridgePatcher knows and every T2TahoeFixup boot-arg it uses.")
    for title, items in (("Problems", result["new"]), ("Already on the base branch", result["known"])):
        if items:
            lines += ["", f"### {title}", ""] + _table(items)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, help="T2TahoeFixup checkout to check")
    parser.add_argument("--bridgepatcher", required=True, help="BridgePatcher checkout (model data, boot-args)")
    parser.add_argument("--bridgepatcher-ref", default="", help="shown in the summary")
    parser.add_argument("--baseline", help="T2TahoeFixup checkout of the base branch; its problems aren't new")
    parser.add_argument("--json")
    parser.add_argument("--summary")
    args = parser.parse_args()

    result = {"fatal": None, "new": [], "known": [],
              "bridgepatcher_ref": args.bridgepatcher_ref or "local checkout"}
    try:
        bp = read_bridgepatcher(Path(args.bridgepatcher).resolve())
    except (SourceError, OSError) as error:
        bp, result["fatal"] = None, f"reading BridgePatcher failed: {error}"

    if bp:
        current = run_tree(Path(args.root).resolve(), bp)
        result["fatal"] = current["fatal"]
        known_keys = set()
        if args.baseline and not current["fatal"]:
            base = run_tree(Path(args.baseline).resolve(), bp)
            if base["fatal"]:
                print(f"baseline could not be checked ({base['fatal']}) - treating every problem as new")
            else:
                known_keys = {_key(p) for p in base["problems"]}
        result["new"] = [p for p in current["problems"] if _key(p) not in known_keys]
        result["known"] = [p for p in current["problems"] if _key(p) in known_keys]

    if result["fatal"]:
        print(f"::error::{result['fatal']}")
    for p in result["new"]:
        print(f"PROBLEM [{p['rule']}] {p['subject']}: {p['message']}")
    for p in result["known"]:
        print(f"already on the base branch [{p['rule']}] {p['subject']}: {p['message']}")
    if not result["fatal"] and not result["new"]:
        print("OK - no new problems")

    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result)

    if result["fatal"]:
        return 2
    return 1 if result["new"] else 0


if __name__ == "__main__":
    sys.exit(main())
