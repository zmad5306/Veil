#!/usr/bin/env bash
set -euo pipefail

# Verify macOS App Sandbox entitlements manifests, Seatbelt helper profiles, and
# embedded code-signature entitlements extracted via `codesign -d --entitlements :-`
# (HLR §5, §7; Story #56).
#
# Usage:
#   scripts/verify-macos-entitlements.sh [--manifest-only]
#   scripts/verify-macos-entitlements.sh --binary <path> --role <desktop|helper>
#   scripts/verify-macos-entitlements.sh --codesign-output <file> --role <desktop|helper>

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DESKTOP_MANIFEST="${REPO_ROOT}/crates/veil-sandbox/profiles/macos/veil-desktop.entitlements"
HELPER_MANIFEST="${REPO_ROOT}/crates/veil-sandbox/profiles/macos/veil-helper.entitlements"
HELPER_SB_PROFILE="${REPO_ROOT}/crates/veil-sandbox/profiles/macos/veil-helper.sb"

MODE="manifest-only"
TARGET_PATH=""
ROLE=""

usage() {
  cat <<'EOF'
Usage:
  verify-macos-entitlements.sh [--manifest-only]
  verify-macos-entitlements.sh --binary <path> --role <desktop|helper>
  verify-macos-entitlements.sh --codesign-output <file> --role <desktop|helper>
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest-only)
      MODE="manifest-only"
      shift
      ;;
    --binary)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --binary requires a file path argument" >&2
        exit 2
      fi
      MODE="binary"
      TARGET_PATH="$2"
      shift 2
      ;;
    --codesign-output)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --codesign-output requires a file path argument" >&2
        exit 2
      fi
      MODE="codesign-output"
      TARGET_PATH="$2"
      shift 2
      ;;
    --role)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --role requires 'desktop' or 'helper'" >&2
        exit 2
      fi
      ROLE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_role() {
  local role="$1"
  if [[ "$role" != "desktop" && "$role" != "helper" ]]; then
    echo "ERROR: --role must be 'desktop' or 'helper' (got '${role}')" >&2
    exit 2
  fi
}

audit_plist_with_python() {
  local file_path="$1"
  local role="$2"
  python3 - "$file_path" "$role" <<'PYEOF'
import sys
import xml.etree.ElementTree as ET

file_path = sys.argv[1]
role = sys.argv[2]

try:
    with open(file_path, "rb") as fh:
        raw_bytes = fh.read()
except OSError as exc:
    sys.stderr.write(f"ERROR: failed to read {file_path}: {exc}\n")
    sys.exit(1)

if b"\x00" in raw_bytes:
    sys.stderr.write(f"ERROR: NUL byte detected in entitlements payload ({file_path})\n")
    sys.exit(1)

try:
    raw_text = raw_bytes.decode("utf-8")
except UnicodeDecodeError as exc:
    sys.stderr.write(f"ERROR: entitlements payload is not valid UTF-8 ({file_path}): {exc}\n")
    sys.exit(1)

# Strip optional codesign diagnostic preamble lines before <?xml or <plist.
xml_start = raw_text.find("<?xml")
plist_start = raw_text.find("<plist")
if xml_start != -1 and (plist_start == -1 or xml_start < plist_start):
    xml_body = raw_text[xml_start:]
elif plist_start != -1:
    xml_body = raw_text[plist_start:]
else:
    sys.stderr.write(f"ERROR: missing <plist> XML document in {file_path}\n")
    sys.exit(1)

try:
    root = ET.fromstring(xml_body)
except ET.ParseError as exc:
    sys.stderr.write(f"ERROR: malformed XML plist in {file_path}: {exc}\n")
    sys.exit(1)

if root.tag != "plist":
    sys.stderr.write(f"ERROR: expected root <plist>, found <{root.tag}> in {file_path}\n")
    sys.exit(1)

children = list(root)
if len(children) != 1 or children[0].tag != "dict":
    sys.stderr.write(f"ERROR: <plist> must contain exactly one top-level <dict> in {file_path}\n")
    sys.exit(1)

dict_elem = children[0]
dict_children = list(dict_elem)
if len(dict_children) % 2 != 0:
    sys.stderr.write(f"ERROR: top-level <dict> has unbalanced key/value entries in {file_path}\n")
    sys.exit(1)

entries = {}
violations = []

for idx in range(0, len(dict_children), 2):
    key_elem = dict_children[idx]
    val_elem = dict_children[idx + 1]
    if key_elem.tag != "key":
        violations.append(f"expected <key> at dict index {idx}, found <{key_elem.tag}>")
        continue
    key_name = (key_elem.text or "").strip()
    if not key_name:
        violations.append(f"empty <key> at dict index {idx}")
        continue
    if key_name in entries:
        violations.append(f"duplicate entitlement key '{key_name}'")
        continue
    if val_elem.tag == "true":
        if list(val_elem) or (val_elem.text and val_elem.text.strip()):
            violations.append(f"malformed <true/> element for '{key_name}'")
        entries[key_name] = True
    elif val_elem.tag == "false":
        if list(val_elem) or (val_elem.text and val_elem.text.strip()):
            violations.append(f"malformed <false/> element for '{key_name}'")
        entries[key_name] = False
    else:
        violations.append(
            f"entitlement '{key_name}' uses unsupported or overly permissive value tag <{val_elem.tag}>"
        )
        entries[key_name] = val_elem.tag

FORBIDDEN_EXACT = {
    "com.apple.security.files.user-selected.read-write",
    "com.apple.security.files.user-selected.read-only",
    "com.apple.security.files.downloads.read-write",
    "com.apple.security.files.downloads.read-only",
    "com.apple.security.files.all",
    "com.apple.security.network.server",
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.debugger",
    "com.apple.security.get-task-allow",
    "com.apple.security.automation.apple-events",
}

FORBIDDEN_PREFIXES = (
    "com.apple.security.temporary-exception.",
    "com.apple.security.device.",
    "com.apple.security.files.",
    "com.apple.security.cs.",
)

if role == "desktop":
    required = {"com.apple.security.app-sandbox"}
    allowed = {
        "com.apple.security.app-sandbox",
        "com.apple.security.network.client",
    }
elif role == "helper":
    required = {
        "com.apple.security.app-sandbox",
        "com.apple.security.inherit",
    }
    allowed = set(required)
else:
    sys.stderr.write(f"ERROR: unsupported role '{role}'\n")
    sys.exit(2)

for req_key in sorted(required):
    if entries.get(req_key) is not True:
        violations.append(f"missing required entitlement '{req_key}' = true for role '{role}'")

for key_name, val in sorted(entries.items()):
    if key_name in FORBIDDEN_EXACT or key_name.startswith(FORBIDDEN_PREFIXES):
        violations.append(f"forbidden entitlement '{key_name}' present for role '{role}'")
    elif role == "helper" and key_name == "com.apple.security.network.client":
        violations.append("forbidden entitlement 'com.apple.security.network.client' present on helper role")
    elif key_name not in allowed:
        violations.append(f"unallowlisted entitlement '{key_name}' present for role '{role}'")
    elif val is not True:
        violations.append(f"entitlement '{key_name}' must be <true/> (got {val!r})")

if violations:
    sys.stderr.write(f"ERROR: entitlements audit failed for {file_path} (role={role}):\n")
    for item in violations:
        sys.stderr.write(f"  - {item}\n")
    sys.exit(1)

print(f"OK: entitlements audit passed for {file_path} (role={role}, keys={sorted(entries.keys())})")
PYEOF
}

audit_plist_fallback_bash() {
  local file_path="$1"
  local role="$2"

  if ! grep -q '<plist' "$file_path" || ! grep -q '<dict>' "$file_path" || ! grep -q '</plist>' "$file_path"; then
    echo "ERROR: malformed plist structure in ${file_path}" >&2
    return 1
  fi

  if ! grep -q '<key>com\.apple\.security\.app-sandbox</key>' "$file_path"; then
    echo "ERROR: missing required entitlement com.apple.security.app-sandbox in ${file_path}" >&2
    return 1
  fi

  if [[ "$role" == "helper" ]]; then
    if ! grep -q '<key>com\.apple\.security\.inherit</key>' "$file_path"; then
      echo "ERROR: missing required entitlement com.apple.security.inherit in ${file_path}" >&2
      return 1
    fi
    if grep -q 'com\.apple\.security\.network\.client' "$file_path"; then
      echo "ERROR: forbidden network.client entitlement in helper manifest ${file_path}" >&2
      return 1
    fi
  fi

  local forbidden_pattern='com\.apple\.security\.(files\.|network\.server|cs\.|get-task-allow|automation\.apple-events|temporary-exception\.|device\.)'
  if grep -Eq "$forbidden_pattern" "$file_path"; then
    echo "ERROR: forbidden entitlement found in ${file_path}" >&2
    return 1
  fi

  echo "OK: bash fallback entitlements audit passed for ${file_path} (role=${role})"
}

audit_entitlements_file() {
  local file_path="$1"
  local role="$2"

  if [[ ! -f "$file_path" ]]; then
    echo "ERROR: entitlements file not found: ${file_path}" >&2
    exit 1
  fi

  if command -v python3 >/dev/null 2>&1; then
    audit_plist_with_python "$file_path" "$role"
  else
    audit_plist_fallback_bash "$file_path" "$role"
  fi
}

audit_seatbelt_profile() {
  local profile_path="$1"
  if [[ ! -f "$profile_path" ]]; then
    echo "ERROR: Seatbelt profile not found: ${profile_path}" >&2
    exit 1
  fi

  local required_rules=(
    "(version 1)"
    "(deny default)"
    "(deny network*)"
    "(deny file-write*)"
    "(deny ipc-posix-shm*)"
    "(deny mach-lookup)"
    "(deny sysctl-write)"
    "(deny process-fork)"
    "(deny process-exec*)"
  )

  local rule
  for rule in "${required_rules[@]}"; do
    if ! grep -Fq "$rule" "$profile_path"; then
      echo "ERROR: Seatbelt profile ${profile_path} missing required rule: ${rule}" >&2
      exit 1
    fi
  done

  if grep -Eq '\(allow[[:space:]]+(default|network|file-write|process-fork|mach-lookup[[:space:]]*\))' "$profile_path"; then
    echo "ERROR: Seatbelt profile ${profile_path} contains forbidden allow directive" >&2
    exit 1
  fi

  echo "OK: Seatbelt profile audit passed for ${profile_path}"
}

case "$MODE" in
  manifest-only)
    audit_entitlements_file "$DESKTOP_MANIFEST" "desktop"
    audit_entitlements_file "$HELPER_MANIFEST" "helper"
    audit_seatbelt_profile "$HELPER_SB_PROFILE"
    ;;
  codesign-output)
    validate_role "$ROLE"
    audit_entitlements_file "$TARGET_PATH" "$ROLE"
    ;;
  binary)
    validate_role "$ROLE"
    if [[ ! -e "$TARGET_PATH" ]]; then
      echo "ERROR: target binary or app bundle does not exist: ${TARGET_PATH}" >&2
      exit 1
    fi
    if ! command -v codesign >/dev/null 2>&1; then
      echo "ERROR: 'codesign' tool is unavailable on this host (requires macOS Xcode CLT). Use --codesign-output <file> for offline verification." >&2
      exit 1
    fi
    TMP_ENTITLEMENTS="$(mktemp)"
    trap 'rm -f "${TMP_ENTITLEMENTS}"' EXIT
    codesign -d --entitlements :- "$TARGET_PATH" >"${TMP_ENTITLEMENTS}"
    if command -v plutil >/dev/null 2>&1; then
      plutil -lint "${TMP_ENTITLEMENTS}" >/dev/null
    fi
    audit_entitlements_file "${TMP_ENTITLEMENTS}" "$ROLE"
    ;;
  *)
    echo "ERROR: unsupported mode '${MODE}'" >&2
    exit 2
    ;;
esac
