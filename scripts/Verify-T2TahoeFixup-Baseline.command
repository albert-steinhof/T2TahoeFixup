#!/bin/zsh
# Read-only hardware baseline verifier for T2TahoeFixup.
# Collects non-identifying system, kext, IORegistry, NVRAM, SEP, and log checks
# and prints a paste-ready Markdown + JSON block for Hardware Test Report issues.

set -u
setopt pipefail 2>/dev/null || true

CYCLE_TAG=""
JSON_ONLY=0
OUT_FILE=""

usage() {
  cat <<'EOF'
Usage: Verify-T2TahoeFixup-Baseline.command [--tag <cycle-tag>] [--out <path>] [--json-only]

Read-only verification of T2TahoeFixup runtime invariants on Intel T2 Macs.
Never writes to NVRAM or disk (unless --out is given) and never reads serials,
MLB, ROM, UUIDs, or ApECID.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      CYCLE_TAG="${2:-}"
      shift 2
      ;;
    --out)
      OUT_FILE="${2:-}"
      shift 2
      ;;
    --json-only)
      JSON_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  print -rn -- "$s"
}

sanitize_cell() {
  local s="$1"
  s="${s//$'\n'/ }"
  s="${s//$'\r'/ }"
  s="${s//|//}"
  print -rn -- "$s"
}

# Dropped T2 models (10) and natively Tahoe-supported T2 models (6).
is_dropped_board_id() {
  case "$1" in
    Mac-937A206F2EE63C01|Mac-1E7E29AD0135F9BC|Mac-827FB448E656EC26|Mac-53FDB3D8DB8CA971|Mac-E7203C0F68AA0004|Mac-7BA5B2D9E42DDD94|Mac-827FAC58A8FDFA22|Mac-226CB3C6A851A671|Mac-0CFF9C7C2B63DF8D|Mac-7BA5B2DFE22DDD8C)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

is_native_board_id() {
  case "$1" in
    Mac-E1008331FDC96864|Mac-5F9802EFE386AA28|Mac-A61BADE1FDAD7B05|Mac-CFF7D910A743CAAF|Mac-AF89B6D9451A490B|Mac-27AD2F918AE68F61)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

model_from_dropped_apboard() {
  case "${1:l}" in
    0x0b|0b) print -rn -- "MacBookPro15,1" ;;
    0x07|07) print -rn -- "MacBookPro15,3" ;;
    0x0c|0c) print -rn -- "MacBookPro15,2" ;;
    0x18|18) print -rn -- "MacBookPro15,4" ;;
    0x3b|3b) print -rn -- "MacBookPro16,3" ;;
    0x0a|0a) print -rn -- "iMacPro1,1" ;;
    0x17|17) print -rn -- "MacBookAir8,1" ;;
    0x37|37) print -rn -- "MacBookAir8,2" ;;
    0x3f|3f) print -rn -- "MacBookAir9,1" ;;
    0x0e|0e) print -rn -- "Macmini8,1" ;;
    *) print -rn -- "" ;;
  esac
}

model_from_dropped_bridge() {
  case "${1:l}" in
    j680ap)  print -rn -- "MacBookPro15,1" ;;
    j780ap)  print -rn -- "MacBookPro15,3" ;;
    j132ap)  print -rn -- "MacBookPro15,2" ;;
    j213ap)  print -rn -- "MacBookPro15,4" ;;
    j223ap)  print -rn -- "MacBookPro16,3" ;;
    j137ap)  print -rn -- "iMacPro1,1" ;;
    j140kap) print -rn -- "MacBookAir8,1" ;;
    j140aap) print -rn -- "MacBookAir8,2" ;;
    j230kap) print -rn -- "MacBookAir9,1" ;;
    j174ap)  print -rn -- "Macmini8,1" ;;
    *) print -rn -- "" ;;
  esac
}

model_from_dropped_board_id() {
  case "$1" in
    Mac-937A206F2EE63C01) print -rn -- "MacBookPro15,1" ;;
    Mac-1E7E29AD0135F9BC) print -rn -- "MacBookPro15,3" ;;
    Mac-827FB448E656EC26) print -rn -- "MacBookPro15,2" ;;
    Mac-53FDB3D8DB8CA971) print -rn -- "MacBookPro15,4" ;;
    Mac-E7203C0F68AA0004) print -rn -- "MacBookPro16,3" ;;
    Mac-7BA5B2D9E42DDD94) print -rn -- "iMacPro1,1" ;;
    Mac-827FAC58A8FDFA22) print -rn -- "MacBookAir8,1" ;;
    Mac-226CB3C6A851A671) print -rn -- "MacBookAir8,2" ;;
    Mac-0CFF9C7C2B63DF8D) print -rn -- "MacBookAir9,1" ;;
    Mac-7BA5B2DFE22DDD8C) print -rn -- "Macmini8,1" ;;
    *) print -rn -- "" ;;
  esac
}

is_laptop_model() {
  case "$1" in
    MacBookPro*|MacBookAir*) return 0 ;;
    *) return 1 ;;
  esac
}

is_dual_gpu_dropped_model() {
  case "$1" in
    MacBookPro15,1|MacBookPro15,3) return 0 ;;
    *) return 1 ;;
  esac
}

extract_ioreg_prop() {
  local dump="$1"
  local prop="$2"
  print -r -- "$dump" | awk -v key="\"$prop\"" '
    !found && index($0, key) > 0 {
      line = $0
      sub(/^.*= */, "", line)
      gsub(/^[<"]+|[>"]+$/, "", line)
      print line
      found = 1
    }
  '
}

# Normalize nvram binary escape output into 0xNN (first little-endian byte).
# macOS nvram prints non-printable bytes as %xx and printable ASCII bytes literally
# (e.g. 0x37 -> "7%00%00%00", 0x3b -> ";%00%00%00", 0x3f -> "?%00%00%00").
parse_nvram_first_byte_hex() {
  local raw="$1"
  local re_pct='^%([0-9a-fA-F]{2})'
  local re_hex='^0x([0-9a-fA-F]{1,2})$'
  raw="${raw##*$'\t'}"
  raw="${raw//$'\r'/}"
  raw="${raw//$'\n'/}"
  if [[ "$raw" == "%%"* ]]; then
    print -rn -- "0x25"
  elif [[ "$raw" =~ $re_pct ]]; then
    print -rn -- "0x${match[1]:l}"
  elif [[ "$raw" =~ $re_hex ]]; then
    printf "0x%02x" $(( 16#${match[1]} ))
  elif [[ -n "$raw" ]]; then
    local first_ch="${raw[1]}"
    printf "0x%02x" "'$first_ch"
  else
    print -rn -- ""
  fi
}

parse_nvram_string() {
  local raw="$1"
  raw="${raw##*$'\t'}"
  raw="${raw//\%00/}"
  raw="${raw//$'\r'/}"
  raw="${raw//$'\n'/}"
  print -rn -- "$raw"
}

# Collect read-only system facts.
MACOS_VERSION="$(sw_vers -productVersion 2>/dev/null || print -rn -- "unknown")"
MACOS_BUILD="$(sw_vers -buildVersion 2>/dev/null || print -rn -- "unknown")"
DARWIN_RELEASE="$(uname -r 2>/dev/null || print -rn -- "0.0.0")"
DARWIN_MAJOR="${DARWIN_RELEASE%%.*}"
HW_MODEL="$(sysctl -n hw.model 2>/dev/null || print -rn -- "unknown")"
HV_VMM_PRESENT="$(sysctl -n kern.hv_vmm_present 2>/dev/null || print -rn -- "unknown")"

IODT_ROOT="$(ioreg -p IODeviceTree -d 2 -r -n / 2>/dev/null || true)"
BOARD_ID="$(extract_ioreg_prop "$IODT_ROOT" "board-id")"
BRIDGE_MODEL="$(extract_ioreg_prop "$IODT_ROOT" "bridge-model")"
BRIDGE_OS_HW_MODEL="$(extract_ioreg_prop "$IODT_ROOT" "BridgeOSHardwareModel")"

SB_GUID="94B73556-2197-4702-82A8-3E1337DAFBFB"
RAW_AP_BOARD_ID="$(nvram "${SB_GUID}:ApBoardID" 2>/dev/null || true)"
RAW_HW_MODEL="$(nvram "${SB_GUID}:HardwareModel" 2>/dev/null || true)"
RAW_SB_POLICY="$(nvram "${SB_GUID}:AppleSecureBootPolicy" 2>/dev/null || true)"
RAW_BOOT_ARGS="$(nvram boot-args 2>/dev/null || true)"
RAW_NVRAM_ALL="$(nvram -p 2>/dev/null || true)"

AP_BOARD_ID="$(parse_nvram_first_byte_hex "$RAW_AP_BOARD_ID")"
SB_HW_MODEL="$(parse_nvram_string "$RAW_HW_MODEL")"
SB_POLICY="$(parse_nvram_first_byte_hex "$RAW_SB_POLICY")"

# Keep only non-sensitive T2/Lilu/kernel debug boot-args.
BOOT_ARGS_RAW="${RAW_BOOT_ARGS#*$'\t'}"
[[ "$BOOT_ARGS_RAW" == "$RAW_BOOT_ARGS" ]] && BOOT_ARGS_RAW=""
typeset -a FILTERED_ARGS=()
HAS_T2_OFF=0
HAS_T2_DORMANT=0
HAS_T2_FORCE=0
HAS_T2_ACM_FALLBACK=0
HAS_T2_NO_ACM=0
HAS_T2_SPOOF_BOARD=0
HAS_T2_NO_APBOARD=0
HAS_T2_NO_VFS=0
for tok in ${(z)BOOT_ARGS_RAW}; do
  case "$tok" in
    -t2tahoefixupoff|-t2off) HAS_T2_OFF=1; FILTERED_ARGS+=("$tok") ;;
    -t2tahoedormant) HAS_T2_DORMANT=1; FILTERED_ARGS+=("$tok") ;;
    -t2tahoeforce) HAS_T2_FORCE=1; FILTERED_ARGS+=("$tok") ;;
    -t2acmfallback) HAS_T2_ACM_FALLBACK=1; FILTERED_ARGS+=("$tok") ;;
    -t2noacmfix) HAS_T2_NO_ACM=1; FILTERED_ARGS+=("$tok") ;;
    -t2spoofboard) HAS_T2_SPOOF_BOARD=1; FILTERED_ARGS+=("$tok") ;;
    -t2noapboardfix) HAS_T2_NO_APBOARD=1; FILTERED_ARGS+=("$tok") ;;
    -t2novfs) HAS_T2_NO_VFS=1; FILTERED_ARGS+=("$tok") ;;
    -t2*|t2tahoe-*|-lilu*|lilucpu=*|-v|keepsyms=*|debug=*|amfi=*|ipc_control_port_options=*)
      FILTERED_ARGS+=("$tok") ;;
  esac
done
BOOT_ARGS_SUMMARY="${(j: :)FILTERED_ARGS}"
[[ -z "$BOOT_ARGS_SUMMARY" ]] && BOOT_ARGS_SUMMARY="(none)"

# Classify real hardware independently of SMBIOS spoofing.
DETECTED_MODEL="$(model_from_dropped_apboard "$AP_BOARD_ID")"
[[ -z "$DETECTED_MODEL" ]] && DETECTED_MODEL="$(model_from_dropped_bridge "$SB_HW_MODEL")"
[[ -z "$DETECTED_MODEL" ]] && DETECTED_MODEL="$(model_from_dropped_board_id "$BOARD_ID")"

HOST_CLASS="other"
if [[ -n "$DETECTED_MODEL" ]]; then
  HOST_CLASS="dropped_t2"
elif is_native_board_id "$BOARD_ID"; then
  HOST_CLASS="native_t2"
  DETECTED_MODEL="$HW_MODEL"
else
  DETECTED_MODEL="$HW_MODEL"
fi

# Loaded kexts (prefer kmutil, fall back to kextstat).
KEXT_LIST=""
if command -v kmutil >/dev/null 2>&1; then
  KEXT_LIST="$(kmutil showloaded --list-only 2>/dev/null || true)"
fi
if [[ -z "$KEXT_LIST" ]] && command -v kextstat >/dev/null 2>&1; then
  KEXT_LIST="$(kextstat 2>/dev/null || true)"
fi

LILU_VER="$(print -r -- "$KEXT_LIST" | awk '!found && /as\.vit9696\.Lilu/ { if (match($0, /\([0-9][^)]*\)/)) { print substr($0, RSTART+1, RLENGTH-2); found = 1 } }')"
T2_VER="$(print -r -- "$KEXT_LIST" | awk '!found && /org\.t2tahoefixup\.T2TahoeFixup/ { if (match($0, /\([0-9][^)]*\)/)) { print substr($0, RSTART+1, RLENGTH-2); found = 1 } }')"
[[ -z "$LILU_VER" ]] && LILU_VER="not_loaded"
[[ -z "$T2_VER" ]] && T2_VER="not_loaded"

# Kext syslog entries from recent boot. Use `command log` so zsh does not invoke its `log` builtin.
T2_LOGS=""
if command -v log >/dev/null 2>&1; then
  T2_LOGS="$(command log show --last 2h --style compact --predicate 'eventMessage CONTAINS "t2fixup"' 2>/dev/null || true)"
fi

# IOService presence probes for chassis drivers and hardware SEP.
has_ioservice_class() {
  local cls="$1"
  local out
  out="$(ioreg -c "$cls" -r -d 1 2>/dev/null || true)"
  [[ "$out" == *"+-o "* ]]
}

HAS_X86PP=0; has_ioservice_class "X86PlatformPlugin" && HAS_X86PP=1
HAS_AGPM=0; has_ioservice_class "AppleGraphicsPowerManagement" && HAS_AGPM=1
HAS_TOPCASE=0
if has_ioservice_class "AppleTopCaseDriverV2" || has_ioservice_class "AppleTopCaseHIDEventDriver" || has_ioservice_class "AppleHIDKeyboardEventDriverV2"; then
  HAS_TOPCASE=1
fi
HAS_MUX=0; has_ioservice_class "AppleMuxControl2" && HAS_MUX=1
HAS_ACM=0; has_ioservice_class "AppleCredentialManager" && HAS_ACM=1
HAS_SEP=0
if has_ioservice_class "AppleSEPManager" || has_ioservice_class "AppleSSE" || has_ioservice_class "AppleKeyStore"; then
  HAS_SEP=1
fi

BIOUTIL_STATUS="unavailable"
if command -v bioutil >/dev/null 2>&1; then
  if bioutil -c >/dev/null 2>&1; then
    BIOUTIL_STATUS="ok"
  else
    BIOUTIL_STATUS="not_enrolled_or_unavailable"
  fi
fi

# Track structured checks.
typeset -a CHECK_IDS=()
typeset -A CHECK_STATUS=()
typeset -A CHECK_DETAIL=()

record_check() {
  local id="$1"
  local st="$2"
  local detail="$3"
  CHECK_IDS+=("$id")
  CHECK_STATUS[$id]="$st"
  CHECK_DETAIL[$id]="$detail"
}

# 1. OS target
if [[ "$DARWIN_MAJOR" == "25" ]]; then
  record_check "os_target" "PASS" "macOS ${MACOS_VERSION} (${MACOS_BUILD}), Darwin ${DARWIN_RELEASE}"
else
  record_check "os_target" "WARN" "macOS ${MACOS_VERSION} (${MACOS_BUILD}), Darwin ${DARWIN_RELEASE} (not Darwin 25 Tahoe)"
fi

# 2. Hardware identity classification
if [[ "$HOST_CLASS" == "dropped_t2" ]]; then
  record_check "hardware_identity" "PASS" "Dropped T2 ${DETECTED_MODEL} (ApBoardID=${AP_BOARD_ID:-unknown}, HardwareModel=${SB_HW_MODEL:-unknown}, hw.model=${HW_MODEL})"
elif [[ "$HOST_CLASS" == "native_t2" ]]; then
  record_check "hardware_identity" "PASS" "Native Tahoe T2 ${DETECTED_MODEL} (board-id=${BOARD_ID:-unknown})"
else
  record_check "hardware_identity" "WARN" "Unclassified host ${HW_MODEL} (board-id=${BOARD_ID:-unknown}, ApBoardID=${AP_BOARD_ID:-unknown})"
fi

# 3. Kext loaded
if [[ "$T2_VER" != "not_loaded" && "$LILU_VER" != "not_loaded" ]]; then
  record_check "kext_loaded" "PASS" "T2TahoeFixup ${T2_VER} + Lilu ${LILU_VER}"
elif [[ "$HAS_T2_OFF" -eq 1 ]]; then
  record_check "kext_loaded" "WARN" "Disabled via -t2off/-t2tahoefixupoff (Lilu=${LILU_VER})"
else
  record_check "kext_loaded" "FAIL" "T2TahoeFixup=${T2_VER}, Lilu=${LILU_VER}"
fi

# 4. Mode & hook health
HOOK_FAILS="$(print -r -- "$T2_LOGS" | grep -E "Failed to hook|Failed to route|staying dormant to prevent" || true)"
INIT_OK="$(print -r -- "$T2_LOGS" | grep -E "Kernel initialization complete" || true)"
DORMANT_LOG="$(print -r -- "$T2_LOGS" | grep -E "staying dormant|skipping all hooks" || true)"

if [[ -z "$T2_LOGS" ]]; then
  record_check "mode_expected" "WARN" "No t2fixup log entries in last 2h (log buffer rolled or Recovery)"
elif [[ -n "$HOOK_FAILS" ]]; then
  record_check "mode_expected" "FAIL" "Hook error in logs: ${HOOK_FAILS%%$'\n'*}"
elif [[ "$HOST_CLASS" == "native_t2" && "$HAS_T2_FORCE" -eq 0 ]]; then
  if [[ -n "$DORMANT_LOG" && -z "$INIT_OK" ]]; then
    record_check "mode_expected" "PASS" "Dormant on native Tahoe T2 model"
  else
    record_check "mode_expected" "FAIL" "Expected dormancy on native Tahoe T2 without -t2tahoeforce"
  fi
elif [[ "$HOST_CLASS" == "dropped_t2" && "$DARWIN_MAJOR" == "25" && "$HAS_T2_DORMANT" -eq 0 && "$HAS_T2_OFF" -eq 0 ]]; then
  if [[ -n "$INIT_OK" ]]; then
    record_check "mode_expected" "PASS" "Active mode initialized cleanly"
  else
    record_check "mode_expected" "FAIL" "Missing 'Kernel initialization complete' on dropped T2 Tahoe host"
  fi
else
  record_check "mode_expected" "PASS" "Log state consistent with current host/boot-args"
fi

# 5. Native board-id & chassis drivers (1.1.8 invariant)
if [[ "$HOST_CLASS" == "dropped_t2" ]]; then
  if [[ "$HAS_T2_SPOOF_BOARD" -eq 1 ]]; then
    record_check "native_board_id" "WARN" "-t2spoofboard active (board-id=${BOARD_ID:-unknown}); X86PP=${HAS_X86PP} AGPM=${HAS_AGPM}"
  elif is_dropped_board_id "$BOARD_ID"; then
    local_missing=()
    [[ "$HAS_X86PP" -eq 0 ]] && local_missing+=("X86PlatformPlugin")
    [[ "$HAS_AGPM" -eq 0 ]] && local_missing+=("AGPM")
    if is_laptop_model "$DETECTED_MODEL" && [[ "$HAS_TOPCASE" -eq 0 ]]; then
      local_missing+=("TopCase")
    fi
    if is_dual_gpu_dropped_model "$DETECTED_MODEL" && [[ "$HAS_MUX" -eq 0 ]]; then
      local_missing+=("AppleMuxControl2")
    fi
    if [[ ${#local_missing[@]} -eq 0 ]]; then
      record_check "native_board_id" "PASS" "Native board-id ${BOARD_ID} preserved; chassis drivers attached"
    else
      record_check "native_board_id" "WARN" "Native board-id ${BOARD_ID} preserved; missing IOService: ${(j:, :)local_missing}"
    fi
  else
    record_check "native_board_id" "FAIL" "board-id is ${BOARD_ID:-empty} (expected native dropped board-id without -t2spoofboard)"
  fi
else
  record_check "native_board_id" "PASS" "board-id=${BOARD_ID:-unknown} (X86PP=${HAS_X86PP} AGPM=${HAS_AGPM})"
fi

# 6. Hardware SEP / ACM preservation (1.1.8 invariant)
ACM_HOOKED=0
if [[ "$T2_LOGS" == *"Hooked ACMKernelUtils::getEOSDeviceType"* ]]; then
  ACM_HOOKED=1
fi
if [[ "$HAS_T2_ACM_FALLBACK" -eq 1 && "$HAS_T2_NO_ACM" -eq 0 ]]; then
  record_check "hardware_sep" "WARN" "-t2acmfallback opt-in active (ACM hooked=${ACM_HOOKED}, bioutil=${BIOUTIL_STATUS})"
elif [[ "$ACM_HOOKED" -eq 1 ]]; then
  record_check "hardware_sep" "FAIL" "ACM software fallback hooked without -t2acmfallback"
elif [[ "$HAS_ACM" -eq 1 && "$HAS_SEP" -eq 1 ]]; then
  record_check "hardware_sep" "PASS" "Hardware SEP/ACM active (ACM=1, SEP=1, bioutil=${BIOUTIL_STATUS})"
else
  record_check "hardware_sep" "WARN" "ACM=${HAS_ACM}, SEP=${HAS_SEP}, bioutil=${BIOUTIL_STATUS}"
fi

# 7. Persistent NVRAM flash cleanliness (no unqualified bridge-model / BridgeOSHardwareModel)
LEAKED_NVRAM="$(print -r -- "$RAW_NVRAM_ALL" | awk -F'\t' '$1 == "bridge-model" || $1 == "BridgeOSHardwareModel" { print $1 }' || true)"
if [[ -z "$LEAKED_NVRAM" ]]; then
  record_check "nvram_hygiene" "PASS" "No unqualified bridge-model/BridgeOSHardwareModel in persistent NVRAM"
else
  record_check "nvram_hygiene" "FAIL" "Persistent NVRAM contains leaked keys: $(print -r -- "$LEAKED_NVRAM" | tr '\n' ' ')"
fi

# 8. Scoped spoof isolation (non-installer shell must see real hw/VMM state)
if [[ "$HV_VMM_PRESENT" != "0" ]]; then
  record_check "scoped_spoof_isolation" "FAIL" "kern.hv_vmm_present=${HV_VMM_PRESENT} leaked to non-installer shell"
elif [[ "$HOST_CLASS" == "dropped_t2" && -n "$AP_BOARD_ID" && -z "$(model_from_dropped_apboard "$AP_BOARD_ID")" ]]; then
  record_check "scoped_spoof_isolation" "FAIL" "ApBoardID=${AP_BOARD_ID} spoof leaked to non-installer nvram read"
else
  record_check "scoped_spoof_isolation" "PASS" "kern.hv_vmm_present=0; ApBoardID=${AP_BOARD_ID:-n/a} unspoofed in shell"
fi

# 9. AppleSecureBootPolicy check
if [[ "$SB_POLICY" == "0x00" ]]; then
  record_check "secure_boot_policy" "PASS" "AppleSecureBootPolicy=0x00 (No Security)"
elif [[ -z "$SB_POLICY" ]]; then
  record_check "secure_boot_policy" "WARN" "AppleSecureBootPolicy absent (requires -t2tahoeforce for NVRAM overrides)"
else
  record_check "secure_boot_policy" "WARN" "AppleSecureBootPolicy=${SB_POLICY} (NVRAM identity overrides guarded off unless 0x00)"
fi

# 10. Optional installer / Cryptex VFS activity
INSTALLER_HITS="$(print -r -- "$T2_LOGS" | grep -E "autoPatchBuildManifest|AppleEFINVRAM ApBoardID|IODTNVRAM ApBoardID|Stage 2: patched" | wc -l | tr -d ' ')"
if [[ "${INSTALLER_HITS:-0}" -gt 0 ]]; then
  record_check "installer_vfs_evidence" "PASS" "${INSTALLER_HITS} installer/Cryptex/VFS event(s) logged in last 2h"
else
  record_check "installer_vfs_evidence" "SKIP" "No installer/update run detected in last 2h"
fi

# Compute overall verdict.
FAIL_COUNT=0
WARN_COUNT=0
for id in "${CHECK_IDS[@]}"; do
  case "${CHECK_STATUS[$id]}" in
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
  esac
done

WORKAROUND_ACTIVE=0
if [[ "$HAS_T2_ACM_FALLBACK" -eq 1 || "$HAS_T2_SPOOF_BOARD" -eq 1 || "$HAS_T2_FORCE" -eq 1 ]]; then
  WORKAROUND_ACTIVE=1
fi

VERDICT="PASS"
if [[ "$FAIL_COUNT" -gt 0 ]]; then
  VERDICT="FAIL"
elif [[ "$WORKAROUND_ACTIVE" -eq 1 || "$WARN_COUNT" -gt 0 ]]; then
  VERDICT="PASS_WITH_WORKAROUND"
fi

# Build JSON payload.
CHECKS_JSON=""
for id in "${CHECK_IDS[@]}"; do
  [[ -n "$CHECKS_JSON" ]] && CHECKS_JSON="${CHECKS_JSON},"
  CHECKS_JSON="${CHECKS_JSON}\"${id}\":{\"status\":\"$(json_escape "${CHECK_STATUS[$id]}")\",\"detail\":\"$(json_escape "${CHECK_DETAIL[$id]}")\"}"
done

JSON_PAYLOAD="{\"schema\":1,\"cycle_tag\":\"$(json_escape "$CYCLE_TAG")\",\"verdict\":\"${VERDICT}\",\"host_class\":\"${HOST_CLASS}\",\"model\":\"$(json_escape "$DETECTED_MODEL")\",\"hw_model\":\"$(json_escape "$HW_MODEL")\",\"board_id\":\"$(json_escape "$BOARD_ID")\",\"bridge_model\":\"$(json_escape "$BRIDGE_MODEL")\",\"ap_board_id\":\"$(json_escape "$AP_BOARD_ID")\",\"secure_boot_policy\":\"$(json_escape "$SB_POLICY")\",\"macos_version\":\"$(json_escape "$MACOS_VERSION")\",\"macos_build\":\"$(json_escape "$MACOS_BUILD")\",\"darwin_release\":\"$(json_escape "$DARWIN_RELEASE")\",\"kext_version\":\"$(json_escape "$T2_VER")\",\"lilu_version\":\"$(json_escape "$LILU_VER")\",\"boot_args\":\"$(json_escape "$BOOT_ARGS_SUMMARY")\",\"checks\":{${CHECKS_JSON}}}"

build_markdown() {
  print -r -- "<!-- t2fixup-baseline:start -->"
  print -r -- "### T2TahoeFixup Baseline Report"
  print -r -- ""
  print -r -- "- **Verdict**: \`${VERDICT}\`"
  [[ -n "$CYCLE_TAG" ]] && print -r -- "- **Cycle Tag**: \`$(sanitize_cell "$CYCLE_TAG")\`"
  print -r -- "- **Model**: \`$(sanitize_cell "$DETECTED_MODEL")\` (\`${HOST_CLASS}\`, \`hw.model=$(sanitize_cell "$HW_MODEL")\`, \`board-id=$(sanitize_cell "${BOARD_ID:-unknown}")\`)"
  print -r -- "- **macOS**: \`$(sanitize_cell "$MACOS_VERSION") (${MACOS_BUILD})\` / Darwin \`$(sanitize_cell "$DARWIN_RELEASE")\`"
  print -r -- "- **Kexts**: \`T2TahoeFixup $(sanitize_cell "$T2_VER")\` / \`Lilu $(sanitize_cell "$LILU_VER")\`"
  print -r -- "- **Boot Args (filtered)**: \`$(sanitize_cell "$BOOT_ARGS_SUMMARY")\`"
  print -r -- ""
  print -r -- "| Check | Status | Details |"
  print -r -- "| --- | --- | --- |"
  for id in "${CHECK_IDS[@]}"; do
    print -r -- "| \`${id}\` | \`${CHECK_STATUS[$id]}\` | $(sanitize_cell "${CHECK_DETAIL[$id]}") |"
  done
  print -r -- ""
  print -r -- '```json'
  print -r -- "${JSON_PAYLOAD}"
  print -r -- '```'
  print -r -- "<!-- t2fixup-baseline:end -->"
}

if [[ "$JSON_ONLY" -eq 1 ]]; then
  OUTPUT="$JSON_PAYLOAD"
else
  OUTPUT="$(build_markdown)"
fi

print -r -- "$OUTPUT"
if [[ -n "$OUT_FILE" ]]; then
  print -r -- "$OUTPUT" > "$OUT_FILE"
fi
