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
#   scripts/verify-macos-entitlements.sh --seatbelt-profile <file>

_script_src="${BASH_SOURCE[0]}"
case "$_script_src" in
  */*)
    _script_dir="${_script_src%/*}"
    _script_dir="${_script_dir:-/}"
    ;;
  *)
    _script_dir="."
    ;;
esac
SCRIPT_DIR="$(cd "$_script_dir" && pwd)"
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
  verify-macos-entitlements.sh --seatbelt-profile <file>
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
    --seatbelt-profile)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --seatbelt-profile requires a file path argument" >&2
        exit 2
      fi
      MODE="seatbelt-profile"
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

require_python3() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: 'python3' is required for strict fail-closed macOS entitlements and Seatbelt SBPL auditing. Install Python 3 and retry." >&2
    exit 1
  fi
}

audit_plist_with_python() {
  local file_path="$1"
  local role="$2"
  require_python3
  python3 - "$file_path" "$role" <<'PYEOF'
import sys
import xml.etree.ElementTree as ET

MAX_ENTITLEMENTS_BYTES = 256 * 1024
file_path = sys.argv[1]
role = sys.argv[2]

try:
    with open(file_path, "rb") as fh:
        raw_bytes = fh.read()
except OSError as exc:
    sys.stderr.write(f"ERROR: failed to read {file_path}: {exc}\n")
    sys.exit(1)

if len(raw_bytes) > MAX_ENTITLEMENTS_BYTES:
    sys.stderr.write(
        f"ERROR: entitlements payload exceeds maximum allowed size ({MAX_ENTITLEMENTS_BYTES} bytes) in {file_path}\n"
    )
    sys.exit(1)

if b"\x00" in raw_bytes:
    sys.stderr.write(f"ERROR: NUL byte detected in entitlements payload ({file_path})\n")
    sys.exit(1)

try:
    raw_text = raw_bytes.decode("utf-8")
except UnicodeDecodeError as exc:
    sys.stderr.write(f"ERROR: entitlements payload is not valid UTF-8 ({file_path}): {exc}\n")
    sys.exit(1)

if raw_text.startswith("\ufeff"):
    raw_text = raw_text[1:]

# Strip optional codesign diagnostic preamble lines before <?xml or <plist.
xml_start = raw_text.find("<?xml")
plist_start = raw_text.find("<plist")
if xml_start != -1 and (plist_start == -1 or xml_start < plist_start):
    start_idx = xml_start
elif plist_start != -1:
    start_idx = plist_start
else:
    sys.stderr.write(f"ERROR: missing <plist> XML document in {file_path}\n")
    sys.exit(1)

preamble = raw_text[:start_idx]
if "<" in preamble or ">" in preamble:
    sys.stderr.write(
        f"ERROR: unexpected XML markup before <plist> in {file_path}\n"
    )
    sys.exit(1)

xml_body = raw_text[start_idx:]

# Strip XML comments first (failing closed on unterminated comments or `--` in comment bodies)
# so comments such as `<!-- <!DOCTYPE fake> -->` cannot mask a real internal DTD subset.
stripped_chunks = []
pos = 0
body_len = len(xml_body)
while pos < body_len:
    c_start = xml_body.find("<!--", pos)
    if c_start == -1:
        stripped_chunks.append(xml_body[pos:])
        break
    stripped_chunks.append(xml_body[pos:c_start])
    c_end = xml_body.find("-->", c_start + 4)
    if c_end == -1:
        sys.stderr.write(f"ERROR: unterminated XML comment in {file_path}\n")
        sys.exit(1)
    if "--" in xml_body[c_start + 4 : c_end]:
        sys.stderr.write(f"ERROR: XML comment must not contain '--' in {file_path}\n")
        sys.exit(1)
    pos = c_end + 3

xml_no_comments = "".join(stripped_chunks)
xml_upper = xml_no_comments.upper()

# Reject internal DTD subsets and ENTITY/ELEMENT/ATTLIST/NOTATION declarations BEFORE Expat,
# scanning ALL `<!DOCTYPE` occurrences with quote-aware `>` matching.
search_pos = 0
while True:
    doctype_idx = xml_upper.find("<!DOCTYPE", search_pos)
    if doctype_idx == -1:
        break
    after_kw = doctype_idx + len("<!DOCTYPE")
    if after_kw >= len(xml_no_comments) or not xml_no_comments[after_kw].isspace():
        sys.stderr.write(f"ERROR: malformed <!DOCTYPE ...> declaration in {file_path}\n")
        sys.exit(1)
    in_quote = None
    scan = after_kw
    closed = False
    while scan < len(xml_no_comments):
        ch = xml_no_comments[scan]
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "[":
                sys.stderr.write(
                    f"ERROR: entitlements plist must not contain internal DTD entity subsets ({file_path})\n"
                )
                sys.exit(1)
            elif ch == ">":
                closed = True
                search_pos = scan + 1
                break
        scan += 1
    if not closed:
        sys.stderr.write(f"ERROR: unterminated <!DOCTYPE ...> declaration in {file_path}\n")
        sys.exit(1)

for forbidden_dtd in ("<!ENTITY", "<!ELEMENT", "<!ATTLIST", "<!NOTATION"):
    if forbidden_dtd in xml_upper:
        sys.stderr.write(
            f"ERROR: entitlements plist must not contain {forbidden_dtd} declarations ({file_path})\n"
        )
        sys.exit(1)

# Parse with insert_comments=True and insert_pis=True and reject any XML Processing Instructions
# (e.g. `<?foo?>` or `<?xmlgarbage?>`) anywhere in the document.
class StrictPlistTreeBuilder(ET.TreeBuilder):
    def pi(self, target, data=None):
        raise ET.ParseError(f"XML processing instruction <?{target}?> is forbidden")

try:
    builder = StrictPlistTreeBuilder(insert_comments=True, insert_pis=True)
    parser = ET.XMLParser(target=builder)
    root = ET.fromstring(xml_body, parser=parser)
except ET.ParseError as exc:
    sys.stderr.write(f"ERROR: malformed XML plist in {file_path}: {exc}\n")
    sys.exit(1)

if root.tag != "plist":
    sys.stderr.write(f"ERROR: expected root <plist>, found <{root.tag}> in {file_path}\n")
    sys.exit(1)

if root.attrib and root.attrib != {"version": "1.0"}:
    sys.stderr.write(
        f"ERROR: unexpected attributes on <plist> in {file_path}: {sorted(root.attrib.items())}\n"
    )
    sys.exit(1)

if (root.text or "").strip():
    sys.stderr.write(f"ERROR: unexpected character data inside <plist> in {file_path}\n")
    sys.exit(1)

plist_children = []
for child in list(root):
    if (child.tail or "").strip():
        sys.stderr.write(f"ERROR: unexpected character data inside <plist> in {file_path}\n")
        sys.exit(1)
    if child.tag is ET.ProcessingInstruction:
        sys.stderr.write(f"ERROR: processing instruction forbidden inside <plist> in {file_path}\n")
        sys.exit(1)
    if child.tag is not ET.Comment:
        plist_children.append(child)

if len(plist_children) != 1 or plist_children[0].tag != "dict":
    sys.stderr.write(f"ERROR: <plist> must contain exactly one top-level <dict> in {file_path}\n")
    sys.exit(1)

dict_elem = plist_children[0]
if dict_elem.attrib:
    sys.stderr.write(f"ERROR: unexpected attributes on <dict> in {file_path}\n")
    sys.exit(1)

if (dict_elem.text or "").strip():
    sys.stderr.write(f"ERROR: unexpected character data inside <dict> in {file_path}\n")
    sys.exit(1)

dict_children = []
for child in list(dict_elem):
    if (child.tail or "").strip():
        sys.stderr.write(f"ERROR: unexpected character data inside <dict> in {file_path}\n")
        sys.exit(1)
    if child.tag is ET.ProcessingInstruction:
        sys.stderr.write(f"ERROR: processing instruction forbidden inside <dict> in {file_path}\n")
        sys.exit(1)
    if child.tag is not ET.Comment:
        dict_children.append(child)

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
    if key_elem.attrib:
        violations.append(f"unexpected attributes on <key> at dict index {idx}")
        continue
    if list(key_elem):
        violations.append(
            f"<key> at dict index {idx} must not contain child elements or XML comments"
        )
        continue
    key_name = key_elem.text or ""
    if not key_name:
        violations.append(f"empty <key> at dict index {idx}")
        continue
    if key_name != key_name.strip():
        violations.append(
            f"<key> at dict index {idx} must not contain leading or trailing whitespace"
        )
        continue
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key_name):
        violations.append(f"<key> at dict index {idx} must not contain control characters")
        continue
    if key_name in entries:
        violations.append(f"duplicate entitlement key '{key_name}'")
        continue
    if val_elem.attrib:
        violations.append(f"unexpected attributes on <{val_elem.tag}> for '{key_name}'")
        continue
    if val_elem.tag == "true":
        if list(val_elem) or val_elem.text is not None:
            violations.append(f"malformed <true/> element for '{key_name}'")
        entries[key_name] = True
    elif val_elem.tag == "false":
        if list(val_elem) or val_elem.text is not None:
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

audit_entitlements_file() {
  local file_path="$1"
  local role="$2"

  if [[ ! -f "$file_path" ]]; then
    echo "ERROR: entitlements file not found: ${file_path}" >&2
    exit 1
  fi

  audit_plist_with_python "$file_path" "$role"
}

audit_seatbelt_profile() {
  local profile_path="$1"
  if [[ ! -f "$profile_path" ]]; then
    echo "ERROR: Seatbelt profile not found: ${profile_path}" >&2
    exit 1
  fi

  require_python3
  python3 - "$profile_path" <<'PYEOF'
import sys

MAX_SBPL_BYTES = 256 * 1024
MAX_SBPL_NESTING_DEPTH = 32
REQUIRED_DENIES = (
    "default",
    "network*",
    "file-write*",
    "ipc-posix-shm*",
    "mach-lookup",
    "sysctl-write",
    "process-fork",
    "process-exec*",
)

profile_path = sys.argv[1]

def fail(msg: str) -> None:
    sys.stderr.write(f"ERROR: Seatbelt profile audit failed ({profile_path}): {msg}\n")
    sys.exit(1)

try:
    with open(profile_path, "rb") as fh:
        raw_bytes = fh.read()
except OSError as exc:
    fail(f"failed to read profile: {exc}")

if len(raw_bytes) > MAX_SBPL_BYTES:
    fail(f"profile exceeds maximum allowed size ({MAX_SBPL_BYTES} bytes)")

if b"\x00" in raw_bytes:
    fail("profile must not contain NUL bytes")

try:
    text = raw_bytes.decode("utf-8")
except UnicodeDecodeError as exc:
    fail(f"profile is not valid UTF-8: {exc}")

ASCII_WS = (" ", "\t", "\n", "\r")

def parse_sbpl(src: str):
    stack = []
    top_level = []
    i = 0
    n = len(src)

    def push_node(node):
        if stack:
            stack[-1].append(node)
        else:
            top_level.append(node)

    while i < n:
        ch = src[i]
        if ch in ASCII_WS:
            i += 1
            continue
        if ch.isspace():
            fail("profile must not contain non-ASCII or vertical whitespace")
        if ch == ";":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "(":
            if len(stack) >= MAX_SBPL_NESTING_DEPTH:
                fail(f"profile exceeds maximum nesting depth ({MAX_SBPL_NESTING_DEPTH})")
            stack.append([])
            i += 1
            continue
        if ch == ")":
            if not stack:
                fail("unbalanced closing parenthesis ')'")
            completed = ("list", stack.pop())
            push_node(completed)
            i += 1
            continue
        if ch == '"':
            i += 1
            buf = []
            closed = False
            while i < n:
                c = src[i]
                i += 1
                if c == "\\":
                    fail("string literals must not contain backslash escape sequences")
                elif c == '"':
                    closed = True
                    break
                else:
                    buf.append(c)
            if not closed:
                fail("unterminated string literal")
            push_node(("str", "".join(buf)))
            continue

        start = i
        while i < n and src[i] not in ASCII_WS and src[i] not in '();"':
            if src[i].isspace():
                fail("profile must not contain non-ASCII or vertical whitespace")
            i += 1
        push_node(("atom", src[start:i]))

    if stack:
        fail("unbalanced opening parenthesis '('")
    return top_level

def validate_sbpl_posix_path(raw: str) -> None:
    if not raw.strip():
        fail("Seatbelt path must not be empty")
    if not raw.startswith("/"):
        fail(f"Seatbelt path must be absolute starting with '/', got {raw!r}")
    if raw == "/":
        fail("Seatbelt path must not be the root directory '/'")
    if raw.endswith("/"):
        fail(f"Seatbelt path must not have a trailing '/', got {raw!r}")
    for ch in raw:
        if ch in '"\\();\x00\n\r' or ord(ch) < 0x20 or ord(ch) == 0x7F:
            fail("Seatbelt path contains forbidden control or SBPL metacharacters")
    if any(seg in ("", ".", "..") for seg in raw.split("/")[1:]):
        fail(f"Seatbelt path must not contain empty, '.', or '..' segments: {raw!r}")

def validate_path_filter(node, allow_subpath: bool) -> None:
    if node[0] != "list":
        fail("file/exec allow filter must be a list expression")
    sub = node[1]
    if len(sub) != 2 or sub[0][0] != "atom" or sub[1][0] != "str":
        fail("path filter must be (literal \"/...\") or (subpath \"/...\")")
    kind = sub[0][1]
    path = sub[1][1]
    if kind == "literal":
        validate_sbpl_posix_path(path)
    elif kind == "subpath" and allow_subpath:
        validate_sbpl_posix_path(path)
    elif kind == "subpath":
        fail("(allow process-exec ...) must not use (subpath ...); only (literal \"/...\") is permitted")
    else:
        fail(f"unallowlisted path filter ({kind} ...)")

def validate_sysctl_filter(node) -> None:
    if node[0] != "list":
        fail("(allow sysctl-read ...) filter must be (sysctl-name \"...\")")
    sub = node[1]
    if len(sub) != 2 or sub[0] != ("atom", "sysctl-name") or sub[1][0] != "str":
        fail("(allow sysctl-read ...) only permits (sysctl-name \"...\") filters")
    name = sub[1][1]
    if not name.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        fail("(sysctl-name ...) must be non-empty and free of control characters")

def check_no_pasteboard(node) -> None:
    kind, val = node
    if kind == "str" and "com.apple.pasteboard" in val:
        fail("profile must not reference com.apple.pasteboard")
    elif kind == "list":
        for child in val:
            check_no_pasteboard(child)

forms = parse_sbpl(text)
if not forms:
    fail("profile must not be empty")

if forms[0] != ("list", [("atom", "version"), ("atom", "1")]):
    fail("profile must begin with (version 1)")

seen_denies = set()

for form in forms[1:]:
    if form[0] != "list":
        fail("top-level entries must be S-expression lists")
    items = form[1]
    if not items or items[0][0] != "atom":
        fail("top-level form must start with an operation keyword")
    head = items[0][1]

    if head == "deny":
        if len(items) != 2 or items[1][0] != "atom":
            fail("(deny ...) forms must be strictly unconditional two-element (deny <operation>) directives")
        op = items[1][1]
        if op in REQUIRED_DENIES:
            seen_denies.add(op)
    elif head == "allow":
        if "default" not in seen_denies:
            fail("(deny default) must appear before any (allow ...) directive")
        if len(items) < 2 or items[1][0] != "atom":
            fail("(allow ...) must specify a single allowlisted operation atom")
        op = items[1][1]
        filters = items[2:]
        if op in ("file-read*", "file-read-data", "file-map-executable"):
            if not filters:
                fail(f"(allow {op}) must include at least one explicit (literal ...) or (subpath ...) filter")
            for flt in filters:
                validate_path_filter(flt, allow_subpath=True)
        elif op == "file-read-metadata":
            for flt in filters:
                validate_path_filter(flt, allow_subpath=True)
        elif op == "sysctl-read":
            for flt in filters:
                validate_sysctl_filter(flt)
        elif op in ("signal", "process-info*"):
            if len(filters) != 1 or filters[0] != ("list", [("atom", "target"), ("atom", "self")]):
                fail(f"(allow {op} ...) must be scoped strictly to (target self)")
        elif op == "process-exec":
            if not filters:
                fail("(allow process-exec ...) must include at least one explicit (literal \"/...\") filter")
            for flt in filters:
                validate_path_filter(flt, allow_subpath=False)
        else:
            fail(f"unallowlisted or forbidden allow action '{op}'")
    else:
        fail(f"unallowlisted top-level form '({head} ...)'")

    check_no_pasteboard(form)

missing = [f"(deny {op})" for op in REQUIRED_DENIES if op not in seen_denies]
if missing:
    fail(f"missing required unconditional deny directives: {', '.join(missing)}")

print(f"OK: Seatbelt profile audit passed for {profile_path}")
PYEOF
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
  seatbelt-profile)
    audit_seatbelt_profile "$TARGET_PATH"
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
    codesign -d --entitlements :- -- "$TARGET_PATH" >"${TMP_ENTITLEMENTS}"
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
