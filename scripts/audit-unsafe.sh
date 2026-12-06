#!/usr/bin/env bash
set -euo pipefail

# Audit Veil Rust source files to ensure `unsafe` code and `allow(unsafe_code)`
# overrides only appear inside explicitly audited FFI / memory-pinning / sandbox
# modules (HLR §4, §5; Issue #3).

# Explicit exact-match allowlist of audited FFI / memory-pinning / OS-sandbox files.
# Any new `unsafe` block or `allow(unsafe_code)` outside this exact list fails CI.
AUDITED_FILES=(
  "crates/veil-crypto/src/memory.rs"
  "crates/veil-sandbox/src/display_capture/macos.rs"
  "crates/veil-sandbox/src/display_capture/mod.rs"
  "crates/veil-sandbox/src/display_capture/windows.rs"
  "crates/veil-sandbox/src/executor.rs"
  "crates/veil-sandbox/src/ipc.rs"
  "crates/veil-sandbox/src/linux/cgroups.rs"
  "crates/veil-sandbox/src/linux/namespaces.rs"
  "crates/veil-sandbox/src/linux/seccomp.rs"
  "crates/veil-sandbox/src/macos/app_sandbox.rs"
  "crates/veil-sandbox/src/macos/secure_enclave.rs"
  "crates/veil-sandbox/src/windows/appcontainer.rs"
  "crates/veil-sandbox/src/windows/vbs_enclave.rs"
  "crates/veil-sandbox/src/windows/wsb.rs"
  "crates/veil-sandbox/tests/display_capture_integration.rs"
  "crates/veil-sandbox/tests/linux_sandbox_integration.rs"
  "crates/veil-sandbox/tests/os_pipe_worker_harness.rs"
  "crates/veil-sandbox/tests/sandbox_executor_integration.rs"
  "crates/veil-sandbox/tests/windows_sandbox_integration.rs"
)

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required to run scripts/audit-unsafe.sh" >&2
  exit 1
fi

python3 - "${AUDITED_FILES[@]}" <<'PY'
import os
import re
import sys
from typing import Optional

audited_files = set(sys.argv[1:])

UNSAFE_TOKEN_RE = re.compile(r"\bunsafe\b")
UNSAFE_ATTR_RE = re.compile(r"\b(?:allow|expect)\s*\([^)]*\bunsafe_code\b", re.DOTALL)
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
SIMPLE_CHAR_ESCAPES = frozenset(("n", "r", "t", "\\", "0", "'", '"'))


def is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def match_rust_char_literal(src: str, q: int, allow_unicode: bool) -> Optional[int]:
    """If src[q:] starts a valid Rust char or byte-char literal (at opening `'`),
    return the index immediately after its closing `'`; otherwise return None."""
    n = len(src)
    if q >= n or src[q] != "'":
        return None

    # 1-3. Escaped char/byte literal: '\X', '\xNN', or '\u{...}'
    if q + 1 < n and src[q + 1] == "\\":
        # 1. Simple 1-char escape ('\n', '\r', '\t', '\\', '\0', '\'', '\"')
        if q + 3 < n and src[q + 2] in SIMPLE_CHAR_ESCAPES and src[q + 3] == "'":
            return q + 4
        # 2. Hex escape ('\xNN')
        if (
            q + 5 < n
            and src[q + 2] == "x"
            and src[q + 3] in HEX_DIGITS
            and src[q + 4] in HEX_DIGITS
            and src[q + 5] == "'"
        ):
            return q + 6
        # 3. Unicode escape ('\u{...}', char literals only)
        if allow_unicode and q + 4 < n and src[q + 1 : q + 4] == "\\u{":
            k = q + 4
            has_hex = False
            while k < n and (src[k] in HEX_DIGITS or src[k] == "_"):
                if src[k] in HEX_DIGITS:
                    has_hex = True
                k += 1
            if has_hex and k + 1 < n and src[k] == "}" and src[k + 1] == "'":
                return k + 2
        return None

    # 4. Plain single character ('c' where c is not '\'', '\\', '\n', or '\r')
    if q + 2 < n and src[q + 1] not in ("'", "\\", "\n", "\r") and src[q + 2] == "'":
        return q + 3

    # 5. Otherwise (lifetime `'a`, `'static`, or loop label `'outer:`)
    return None


def strip_rust_comments_and_literals(src: str) -> str:
    """Strip Rust // comments, nested /* */ comments, string literals, and char literals
    while preserving newline positions for accurate violation line reporting."""
    out = []
    n = len(src)
    i = 0

    while i < n:
        ch = src[i]

        # 1. Line comment: //...
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # 2. Nested block comment: /* ... /* ... */ ... */
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            out.append(" ")
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        # 3. Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        prev_is_ident = i > 0 and is_ident_char(src[i - 1])
        if not prev_is_ident:
            raw_prefix_len = 0
            if ch == "r":
                raw_prefix_len = 1
            elif ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
                raw_prefix_len = 2

            if raw_prefix_len > 0:
                j = i + raw_prefix_len
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    i = j + 1
                    out.append(" ")
                    closing = '"' + ("#" * hashes)
                    while i < n:
                        if src.startswith(closing, i):
                            i += len(closing)
                            break
                        if src[i] == "\n":
                            out.append("\n")
                        i += 1
                    continue

            # Byte/C normal string prefix: b"...", c"..."
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                i += 2
                out.append(" ")
                while i < n:
                    if src[i] == "\\" and i + 1 < n:
                        if src[i + 1] == "\n":
                            out.append("\n")
                        i += 2
                    elif src[i] == '"':
                        i += 1
                        break
                    else:
                        if src[i] == "\n":
                            out.append("\n")
                        i += 1
                continue

        # 4. Normal string literal: "..."
        if ch == '"':
            i += 1
            out.append(" ")
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    if src[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        # 5. Byte-character literal (b'x', b'\\', b'\'', b'\xNN'), only when
        #    `b` is not preceded by an identifier char; fall through if invalid.
        if not prev_is_ident and ch == "b" and i + 1 < n and src[i + 1] == "'":
            end_idx = match_rust_char_literal(src, i + 1, allow_unicode=False)
            if end_idx is not None:
                i = end_idx
                out.append(" ")
                continue

        # 6. Character literal ('x', '\n', '\\', '\'', '\xNN', '\u{...}'),
        #    leaving Rust lifetimes ('a, 'static, '_) and labels untouched.
        if ch == "'":
            end_idx = match_rust_char_literal(src, i, allow_unicode=True)
            if end_idx is not None:
                i = end_idx
                out.append(" ")
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def find_violations(src: str) -> list[tuple[int, str]]:
    cleaned = strip_rust_comments_and_literals(src)
    orig_lines = src.splitlines()
    hits: dict[int, str] = {}

    for pattern in (UNSAFE_TOKEN_RE, UNSAFE_ATTR_RE):
        for match in pattern.finditer(cleaned):
            line_no = cleaned.count("\n", 0, match.start()) + 1
            if line_no not in hits:
                line_text = orig_lines[line_no - 1] if 0 < line_no <= len(orig_lines) else ""
                hits[line_no] = line_text

    return sorted(hits.items())


violations = 0
for root, dirs, files in os.walk("./crates"):
    dirs.sort()
    files.sort()
    for name in files:
        if not name.endswith(".rs"):
            continue
        full_path = os.path.join(root, name)
        rel = os.path.normpath(full_path).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel in audited_files:
            continue

        with open(full_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()

        file_hits = find_violations(content)
        if file_hits:
            print(
                f"ERROR: Unaudited unsafe code or unsafe_code exemption found in {rel}:",
                file=sys.stderr,
            )
            for line_no, line_text in file_hits:
                print(f"{line_no}:{line_text}", file=sys.stderr)
            violations += 1

if violations > 0:
    print(f"Unsafe-code audit failed with {violations} violating file(s).", file=sys.stderr)
    sys.exit(1)

print(
    f"Unsafe-code audit passed: zero unaudited unsafe blocks or exemptions outside explicit allowlist ({len(audited_files)} audited FFI files)."
)
PY
