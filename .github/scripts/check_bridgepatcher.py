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

Nothing of either tree is built or executed. src/ is read as text, and
BridgePatcher's datasets (smbios_data, model_array, os_data) and Python files
are parsed statically via ast (never imported or executed).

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
                         [--json OUT] [--summary OUT.md]

Exit code: 0 = OK, 1 = problems (new ones, if --baseline is given),
           2 = the check itself could not run against --root.
"""

from __future__ import annotations

import argparse
import ast
import json
import plistlib
import re
import sys
from pathlib import Path

BOARD_ID_RE = re.compile(r"Mac-[0-9A-F]{16}")
BOOT_ARG_RE = re.compile(r"(?<![\w-])(-t2[a-z0-9]+|t2tahoe-[a-z0-9]+)(?![\w-])")
STRING_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
PACKAGES = ("bridgepatcher", "opencore_legacy_patcher")  # current and pre-rename package directories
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

    wifi_identities: list[tuple[str, str]] = []
    if "kDroppedWifiT2Identities" in manifest:
        wifi_identities = re.findall(
            r'\{\s*"([^"]+)"\s*,\s*0x[0-9A-Fa-f]+\s*,\s*"([^"]+)"\s*\}',
            _array_body(manifest, "kDroppedWifiT2Identities", "src/t2_manifest.cpp"),
        )
    kext["wifi_identities"] = wifi_identities
    m_sys_wifi = re.search(r'\bkSystemWifiPrefix\s*\[\s*\]\s*=\s*"([^"]+)"\s*;', manifest)
    m_loc_wifi = re.search(r'\bkLocalWifiPrefix\s*\[\s*\]\s*=\s*"([^"]+)"\s*;', manifest)
    kext["wifi_system_prefix"] = m_sys_wifi.group(1) if m_sys_wifi else ""
    kext["wifi_local_prefix"] = m_loc_wifi.group(1) if m_loc_wifi else ""

    wifi_pci_matches: set[str] = set()
    inj_plist = root / "wifi" / "T2WLANInjector.kext" / "Contents" / "Info.plist"
    if inj_plist.is_file():
        try:
            inj = plistlib.loads(inj_plist.read_bytes())
            for pers in (inj.get("IOKitPersonalities") or {}).values():
                if isinstance(pers, dict):
                    for match in pers.get("IONameMatch") or []:
                        if isinstance(match, str):
                            wifi_pci_matches.add(match.lower())
        except Exception as error:
            raise SourceError(f"reading {inj_plist.relative_to(root)} failed: {error}") from error
    kext["wifi_pci_matches"] = wifi_pci_matches

    wifi_manifests: dict[str, set[tuple[str, int]]] = {}
    manifests_dir = root / "wifi" / "manifests"
    if manifests_dir.is_dir():
        for mpath in sorted(manifests_dir.glob("*.json")):
            try:
                doc = json.loads(mpath.read_text(encoding="utf-8"))
            except (OSError, ValueError) as error:
                raise SourceError(f"reading {mpath.relative_to(root)} failed: {error}") from error
            for item in doc.get("entries") or []:
                relpath = item.get("relpath")
                sha = item.get("sha256")
                size = item.get("size")
                if isinstance(relpath, str) and isinstance(sha, str) and type(size) is int:
                    wifi_manifests.setdefault(relpath, set()).add((sha.lower(), size))
    kext["wifi_manifests"] = wifi_manifests
    return kext


# ----------------------------------------------------------------------------
# BridgePatcher
# ----------------------------------------------------------------------------

def _package_dir(bp_root: Path) -> Path:
    for name in PACKAGES:
        if (bp_root / name / "datasets" / "smbios_data.py").is_file():
            return bp_root / name
    raise SourceError(f"{bp_root} has no {PACKAGES[0]}/datasets/smbios_data.py - is it a BridgePatcher checkout?")


def _parse_python(path: Path) -> ast.Module:
    try:
        return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError) as error:
        raise SourceError(f"parsing {path.name} failed: {type(error).__name__}: {error}") from error


def _extract_int_constant(node: ast.AST):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and type(node.operand.value) is int
    ):
        return -node.operand.value
    return None


def _parse_os_data(path: Path) -> dict[str, int]:
    tree = _parse_python(path)
    values: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "os_data":
            for stmt in node.body:
                target = None
                value_node = None
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    target, value_node = stmt.targets[0].id, stmt.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                    target, value_node = stmt.target.id, stmt.value
                if target is not None and value_node is not None:
                    int_val = _extract_int_constant(value_node)
                    if int_val is not None:
                        values[target] = int_val
    if "tahoe" not in values:
        raise SourceError("couldn't find os_data.tahoe in datasets/os_data.py")
    return values


def _parse_t2_macs(path: Path) -> list[str]:
    tree = _parse_python(path)
    for node in tree.body:
        value_node = None
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "T2Macs" for t in node.targets):
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "T2Macs":
            value_node = node.value
        if value_node is not None:
            if not isinstance(value_node, (ast.List, ast.Tuple)):
                raise SourceError("model_array.T2Macs is not a literal list/tuple")
            macs = [
                elt.value for elt in value_node.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
            if macs:
                return macs
    raise SourceError("BridgePatcher's model_array.T2Macs is empty or has no model data")


def _resolve_os_version(node: ast.AST, os_values: dict[str, int]):
    int_val = _extract_int_constant(node)
    if int_val is not None:
        return int_val
    if isinstance(node, ast.Attribute):
        attr = node.attr
        if attr == "value" and isinstance(node.value, ast.Attribute):
            attr = node.value.attr
        if attr in os_values:
            return os_values[attr]
    return None


def _parse_smbios_data(path: Path, os_values: dict[str, int]) -> dict[str, dict]:
    tree = _parse_python(path)
    dict_node = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "smbios_dictionary" for t in node.targets
        ):
            dict_node = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "smbios_dictionary"
        ):
            dict_node = node.value
    if not isinstance(dict_node, ast.Dict):
        raise SourceError("couldn't find smbios_dictionary dict in datasets/smbios_data.py")

    smbios: dict[str, dict] = {}
    for key_node, val_node in zip(dict_node.keys, dict_node.values):
        if not (isinstance(key_node, ast.Constant) and isinstance(key_node.value, str)):
            continue
        if not isinstance(val_node, ast.Dict):
            continue
        entry: dict = {}
        for fk, fv in zip(val_node.keys, val_node.values):
            if not (isinstance(fk, ast.Constant) and isinstance(fk.value, str)):
                continue
            if fk.value in ("Board ID", "SecureBootModel"):
                if isinstance(fv, ast.Constant) and (fv.value is None or isinstance(fv.value, str)):
                    entry[fk.value] = fv.value
            elif fk.value == "Max OS Supported":
                resolved = _resolve_os_version(fv, os_values)
                if resolved is not None:
                    entry[fk.value] = resolved
        smbios[key_node.value] = entry
    return smbios


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                ids.add(id(first.value))
    return ids


def _find_top_level_value(tree: ast.Module, name: str):
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node.value
    return None


def _parse_t2_wifi_data(package_dir: Path) -> dict | None:
    wifi_data_path = package_dir / "datasets" / "t2_wifi_data.py"
    if not wifi_data_path.is_file():
        return None
    tree = _parse_python(wifi_data_path)

    def _literal(name: str, default):
        val = _find_top_level_value(tree, name)
        if val is None:
            return default
        try:
            return ast.literal_eval(val)
        except (ValueError, TypeError) as error:
            raise SourceError(f"parsing {name} in datasets/t2_wifi_data.py failed: {error}") from error

    verified_models = _literal("T2_DROPPED_WIFI_VERIFIED_MODELS", {})
    pending_models = _literal("T2_DROPPED_WIFI_PENDING_MODELS", {})
    chip_device_ids = _literal("T2_DROPPED_WIFI_CHIP_DEVICE_IDS", {})
    verified_manifests = _literal("T2_WIFI_VERIFIED_MANIFESTS", {})
    verified_manifest_revisions = _literal("T2_WIFI_VERIFIED_MANIFEST_REVISIONS", {})

    local_root = ""
    system_root = ""
    fw_helper = package_dir / "support" / "t2_wifi_firmware.py"
    if fw_helper.is_file():
        fw_tree = _parse_python(fw_helper)
        for var_name, target_key in (
            ("LOCAL_WIFI_FIRMWARE_ROOT", "local"),
            ("SYSTEM_WIFI_FIRMWARE_ROOT", "system"),
        ):
            val = _find_top_level_value(fw_tree, var_name)
            raw_path = ""
            if isinstance(val, ast.Call) and val.args and isinstance(val.args[0], ast.Constant) and isinstance(val.args[0].value, str):
                raw_path = val.args[0].value
            elif isinstance(val, ast.Constant) and isinstance(val.value, str):
                raw_path = val.value
            if raw_path:
                norm = "/" + raw_path.strip("/") + "/"
                if target_key == "local":
                    local_root = norm
                else:
                    system_root = norm

    return {
        "verified_models": verified_models,
        "pending_models": pending_models,
        "chip_device_ids": chip_device_ids,
        "verified_manifests": verified_manifests,
        "verified_manifest_revisions": verified_manifest_revisions,
        "local_root": local_root,
        "system_root": system_root,
    }


def read_bridgepatcher(bp_root: Path) -> dict:
    """Parse BridgePatcher datasets and Python string literals statically via ast (no code execution)."""
    package_dir = _package_dir(bp_root)
    datasets = package_dir / "datasets"
    os_values = _parse_os_data(datasets / "os_data.py")
    tahoe = os_values["tahoe"]
    t2_macs = _parse_t2_macs(datasets / "model_array.py")
    smbios = _parse_smbios_data(datasets / "smbios_data.py", os_values)
    wifi = _parse_t2_wifi_data(package_dir)

    models = {}
    for model in t2_macs:
        data = smbios.get(model) or {}
        board = data.get("Board ID")
        max_os = data.get("Max OS Supported")
        if not isinstance(board, str) or max_os is None:
            continue
        sbm = data.get("SecureBootModel")
        models[model] = {
            "board": board,
            "bridge": f"{sbm}ap".lower() if isinstance(sbm, str) and sbm else None,
            "dropped": max_os < tahoe,
        }
    if not models:
        raise SourceError("BridgePatcher's model_array.T2Macs is empty or has no model data")

    board_to_model = {
        v["Board ID"]: m
        for m, v in smbios.items()
        if isinstance(v, dict) and isinstance(v.get("Board ID"), str)
    }

    boot_args = {}
    for path in sorted(package_dir.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        docstrings = _docstring_nodes(tree)
        string_nodes = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
        ]
        string_nodes.sort(key=lambda n: (getattr(n, "lineno", 1), getattr(n, "col_offset", 0)))
        for node in string_nodes:
            for arg in BOOT_ARG_RE.findall(node.value):
                boot_args.setdefault(arg, f"{path.relative_to(bp_root).as_posix()}:{getattr(node, 'lineno', 1)}")
    return {"models": models, "board_to_model": board_to_model, "boot_args": boot_args, "wifi": wifi}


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

    wifi = bp.get("wifi")
    if isinstance(wifi, dict):
        expected_wifi_models: dict[str, tuple[str, str]] = {}
        for table in (wifi.get("verified_models") or {}, wifi.get("pending_models") or {}):
            for model, pair in table.items():
                if isinstance(model, str) and isinstance(pair, (tuple, list)) and len(pair) == 2:
                    expected_wifi_models[model] = (str(pair[0]), str(pair[1]))

        kext_wifi_set = set(kext.get("wifi_identities") or [])
        expected_wifi_identities: set[tuple[str, str]] = set()
        for model, (_chip, subdir) in sorted(expected_wifi_models.items()):
            mdata = bp["models"].get(model)
            if not mdata or not mdata.get("bridge"):
                continue
            ident = (mdata["bridge"], mdata["board"])
            expected_wifi_identities.add(ident)
            if ident not in kext_wifi_set:
                report("wifi-dropped-model", f"{model} ({mdata['board']})",
                       f"{model} ({mdata['bridge']}) is in BridgePatcher's t2_wifi_data.py, "
                       "but missing from kDroppedWifiT2Identities in src/t2_manifest.cpp")
            chip_prefix = subdir.split("__", 1)[0] + "__"
            if chip_prefix not in kext["strings"]:
                report("wifi-firmware-path", chip_prefix,
                       f"BridgePatcher expects Wi-Fi firmware prefix {chip_prefix} ({model}), "
                       "but src/ does not reference it")

        for bridge, board in sorted(kext_wifi_set - expected_wifi_identities):
            report("wifi-dropped-model", f"{bridge} ({board})",
                   "kDroppedWifiT2Identities lists a model not present in BridgePatcher's t2_wifi_data.py")

        if wifi.get("local_root") and kext.get("wifi_local_prefix") != wifi["local_root"]:
            report("wifi-firmware-path", "kLocalWifiPrefix",
                   f"T2TahoeFixup uses {kext.get('wifi_local_prefix')!r}, but BridgePatcher stages to {wifi['local_root']!r}")
        if wifi.get("system_root") and kext.get("wifi_system_prefix") != wifi["system_root"]:
            report("wifi-firmware-path", "kSystemWifiPrefix",
                   f"T2TahoeFixup uses {kext.get('wifi_system_prefix')!r}, but BridgePatcher expects {wifi['system_root']!r}")

        pci_matches = kext.get("wifi_pci_matches") or set()
        for chip, dev_id in sorted((wifi.get("chip_device_ids") or {}).items()):
            if type(dev_id) is not int:
                continue
            expected_pci = f"pci14e4,{dev_id:04x}"
            if expected_pci not in pci_matches:
                report("wifi-pci-id", f"{chip} ({expected_pci})",
                       f"BridgePatcher expects {expected_pci} for {chip}, but T2WLANInjector.kext IONameMatch doesn't include it")

        kext_manifests = kext.get("wifi_manifests") or {}

        def _iter_manifest_files(subdir_val) -> list[dict]:
            if isinstance(subdir_val, dict):
                if subdir_val and all(isinstance(v, dict) for v in subdir_val.values()):
                    return list(subdir_val.values())
                return [subdir_val]
            if isinstance(subdir_val, (list, tuple)):
                return [m for m in subdir_val if isinstance(m, dict)]
            return []

        seen_manifest_checks: set[tuple[str, str, int]] = set()
        for manifest_table in (
            wifi.get("verified_manifests") or {},
            wifi.get("verified_manifest_revisions") or {},
        ):
            if not isinstance(manifest_table, dict):
                continue
            for subdir, subdir_val in sorted(manifest_table.items()):
                for files in _iter_manifest_files(subdir_val):
                    for filename, meta in sorted(files.items()):
                        if not (isinstance(meta, (tuple, list)) and len(meta) == 2):
                            continue
                        relpath = f"{subdir}/{filename}"
                        expected_digest = (str(meta[0]).lower(), int(meta[1]))
                        check_key = (relpath, expected_digest[0], expected_digest[1])
                        if check_key in seen_manifest_checks:
                            continue
                        seen_manifest_checks.add(check_key)
                        if expected_digest not in kext_manifests.get(relpath, set()):
                            report("wifi-manifest-digest", relpath,
                                   f"BridgePatcher verified digest ({expected_digest[0][:12]}..., {expected_digest[1]} B) "
                                   "is missing from wifi/manifests/*.json in T2TahoeFixup")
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
