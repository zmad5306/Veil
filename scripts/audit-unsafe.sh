#!/usr/bin/env bash
set -euo pipefail

# Audit Veil Rust source files to ensure `unsafe` code and `allow(unsafe_code)`
# overrides only appear inside explicitly audited FFI / memory-pinning / sandbox
# modules (HLR §4, §5; Issue #3).

# Explicit exact-match allowlist of audited FFI / memory-pinning / OS-sandbox files.
# Any new `unsafe` block or `allow(unsafe_code)` outside this exact list fails CI.
AUDITED_FILES=(
  "crates/veil-crypto/src/memory.rs"
  "crates/veil-lok-worker/src/ffi.rs"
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
UNSAFE_ATTR_RE = re.compile(
    r"\b(?:r#)?(?:allow|expect|warn)\s*\([^)]*\b(?:r#)?unsafe_code\b", re.DOTALL
)
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
SIMPLE_CHAR_ESCAPES = frozenset(("n", "r", "t", "\\", "0", "'", '"'))
# Rust's immutable non-ASCII Pattern_White_Space codepoints (rustc_lexer::is_whitespace).
NON_ASCII_WHITESPACE = frozenset(("\u0085", "\u200e", "\u200f", "\u2028", "\u2029"))
ASCII_WHITESPACE = frozenset((" ", "\t", "\n", "\r", "\x0b", "\x0c"))
RUST_WHITESPACE = ASCII_WHITESPACE | NON_ASCII_WHITESPACE
CRATES_DIR = "./crates"


def is_ident_start(ch: str) -> bool:
    if ch.isascii():
        return ch == "_" or ch.isalpha()
    # Outside comments/literals, all Rust punctuation, delimiters, operators, and
    # string/char prefixes are strictly ASCII; treating every non-ASCII, non-whitespace
    # codepoint as identifier-capable is immune to Python-vs-rustc Unicode version skew.
    return ch not in NON_ASCII_WHITESPACE


def is_ident_continue(ch: str) -> bool:
    if ch.isascii():
        return ch == "_" or ch.isalnum()
    return ch not in NON_ASCII_WHITESPACE


def find_shebang_end(src: str, start: int) -> Optional[int]:
    """Match rustc_lexer::strip_shebang: if src[start:] begins with `#!` that is NOT
    followed (after trivial whitespace/non-doc comments) by `[`, return the index of
    the first `\\n` (or len(src) if EOF); otherwise return None."""
    n = len(src)
    if not src.startswith("#!", start):
        return None

    j = start + 2
    while j < n:
        ch = src[j]
        if ch in RUST_WHITESPACE:
            j += 1
            continue
        # Non-doc line comment: // not followed by ! and not /// followed by non-/
        if ch == "/" and j + 1 < n and src[j + 1] == "/":
            if j + 2 < n and src[j + 2] == "!":
                break
            if j + 2 < n and src[j + 2] == "/" and (j + 3 >= n or src[j + 3] != "/"):
                break
            j += 2
            while j < n and src[j] != "\n":
                j += 1
            continue
        # Non-doc terminated nested block comment: /* not /*! and not /** (unless /**/ or /***)
        if ch == "/" and j + 1 < n and src[j + 1] == "*":
            if j + 2 < n and src[j + 2] == "!":
                break
            if (
                j + 2 < n
                and src[j + 2] == "*"
                and j + 3 < n
                and src[j + 3] not in ("*", "/")
            ):
                break
            depth = 1
            j += 2
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth > 0:
                break
            continue
        break

    if j < n and src[j] == "[":
        return None

    nl = src.find("\n", start + 2)
    return n if nl == -1 else nl


def consume_literal_suffix(src: str, idx: int) -> int:
    """Advance past any Rust literal suffix (identifier immediately following a literal)."""
    n = len(src)
    if idx < n and is_ident_start(src[idx]):
        idx += 1
        while idx < n and is_ident_continue(src[idx]):
            idx += 1
    return idx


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
    using atomic rustc_lexer-style token dispatch while preserving newline positions for
    accurate violation line reporting."""
    out = []
    n = len(src)
    i = 0

    # Strip optional leading UTF-8 BOM (\ufeff) just like rustc.
    if src.startswith("\ufeff"):
        out.append(" ")
        i = 1

    # Strip optional Rust shebang line (#!...) without breaking #![...] inner attributes.
    shebang_end = find_shebang_end(src, i)
    if shebang_end is not None:
        out.append(" ")
        i = shebang_end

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

        # 3. Raw string / raw byte string / raw C string:
        #    r#*"..."#*, br#*"..."#*, cr#*"..."#* (+ optional literal suffix)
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
                i = consume_literal_suffix(src, i)
                continue

        # 4. Raw identifier: r#<ident> (consumed atomically so `r#r#"..."` never
        #    mislexes the trailing `r#"` as a raw string literal)
        if ch == "r" and i + 2 < n and src[i + 1] == "#" and is_ident_start(src[i + 2]):
            end_idx = i + 3
            while end_idx < n and is_ident_continue(src[end_idx]):
                end_idx += 1
            out.append(src[i:end_idx])
            i = end_idx
            continue

        # 5. Byte string / C string: b"...", c"..." (+ optional literal suffix)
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
            i = consume_literal_suffix(src, i)
            continue

        # 6. Byte-character literal: b'...' (+ optional literal suffix)
        if ch == "b" and i + 1 < n and src[i + 1] == "'":
            end_idx = match_rust_char_literal(src, i + 1, allow_unicode=False)
            if end_idx is not None:
                i = consume_literal_suffix(src, end_idx)
                out.append(" ")
                continue

        # 7. Normal string literal: "..." (+ optional literal suffix)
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
            i = consume_literal_suffix(src, i)
            continue

        # 8. Char literal ('...') vs raw lifetime ('r#<ident>) vs lifetime/label ('<ident>)
        if ch == "'":
            end_idx = match_rust_char_literal(src, i, allow_unicode=True)
            if end_idx is not None:
                i = consume_literal_suffix(src, end_idx)
                out.append(" ")
                continue
            if i + 3 < n and src[i + 1 : i + 3] == "r#" and is_ident_start(src[i + 3]):
                end_idx = i + 4
                while end_idx < n and is_ident_continue(src[end_idx]):
                    end_idx += 1
                out.append(src[i:end_idx])
                i = end_idx
                continue
            if i + 1 < n and is_ident_start(src[i + 1]):
                end_idx = i + 2
                while end_idx < n and is_ident_continue(src[end_idx]):
                    end_idx += 1
                out.append(src[i:end_idx])
                i = end_idx
                continue
            out.append(ch)
            i += 1
            continue

        # 9. Numeric literal + optional trailing suffix (e.g. 0r"...", 1_usize, 1.0r)
        if ch.isascii() and ch.isdigit():
            end_idx = i + 1
            while end_idx < n and is_ident_continue(src[end_idx]):
                end_idx += 1
            out.append(src[i:end_idx])
            i = end_idx
            continue

        # 10. Non-ASCII Rust Pattern_White_Space (normalized to ASCII space while
        #     preserving \n line counts so regex \s matches uniformly)
        if ch in NON_ASCII_WHITESPACE:
            out.append(" ")
            i += 1
            continue

        # 11. Plain identifier (consumed atomically so `foor"..."` never mislexes `r"..."`)
        if is_ident_start(ch):
            end_idx = i + 1
            while end_idx < n and is_ident_continue(src[end_idx]):
                end_idx += 1
            out.append(src[i:end_idx])
            i = end_idx
            continue

        # 12. Any other character (punctuation, whitespace, newlines, etc.)
        out.append(ch)
        i += 1

    return "".join(out)


def find_violations(src: str) -> list[tuple[int, str]]:
    cleaned = strip_rust_comments_and_literals(src)
    orig_lines = [line.rstrip("\r") for line in src.split("\n")]
    hits: dict[int, str] = {}

    for pattern in (UNSAFE_TOKEN_RE, UNSAFE_ATTR_RE):
        for match in pattern.finditer(cleaned):
            line_no = cleaned.count("\n", 0, match.start()) + 1
            if line_no not in hits:
                line_text = orig_lines[line_no - 1] if 0 < line_no <= len(orig_lines) else ""
                hits[line_no] = line_text

    return sorted(hits.items())


if not os.path.isdir(CRATES_DIR):
    print(
        f"ERROR: Required workspace directory '{CRATES_DIR}' not found (run from repository root).",
        file=sys.stderr,
    )
    sys.exit(1)


def on_walk_error(err: OSError) -> None:
    print(
        f"ERROR: Failed to traverse '{err.filename or CRATES_DIR}': {err.strerror or err}",
        file=sys.stderr,
    )
    sys.exit(1)


violations = 0
scanned_rs_files = 0
seen_files = set()
for root, dirs, files in os.walk(CRATES_DIR, onerror=on_walk_error):
    dirs.sort()
    files.sort()
    for name in files:
        if not name.endswith(".rs"):
            continue
        scanned_rs_files += 1
        full_path = os.path.join(root, name)
        rel = os.path.normpath(full_path).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        seen_files.add(rel)
        if rel in audited_files:
            continue

        try:
            with open(full_path, "r", encoding="utf-8", errors="replace", newline="") as fh:
                content = fh.read()
        except OSError as err:
            print(
                f"ERROR: Failed to read '{rel}': {err.strerror or err}",
                file=sys.stderr,
            )
            sys.exit(1)

        file_hits = find_violations(content)
        if file_hits:
            print(
                f"ERROR: Unaudited unsafe code or unsafe_code exemption found in {rel}:",
                file=sys.stderr,
            )
            for line_no, line_text in file_hits:
                print(f"{line_no}:{line_text}", file=sys.stderr)
            violations += 1

if scanned_rs_files == 0:
    print(
        f"ERROR: No .rs files found under '{CRATES_DIR}'; refusing to pass empty audit.",
        file=sys.stderr,
    )
    sys.exit(1)

stale_entries = sorted(audited_files - seen_files)
if stale_entries:
    print(
        "ERROR: Stale AUDITED_FILES allowlist entry/entries not found on disk:",
        file=sys.stderr,
    )
    for missing in stale_entries:
        print(f"  - {missing}", file=sys.stderr)
    sys.exit(1)

if violations > 0:
    print(f"Unsafe-code audit failed with {violations} violating file(s).", file=sys.stderr)
    sys.exit(1)

print(
    f"Unsafe-code audit passed: zero unaudited unsafe blocks or exemptions outside explicit allowlist ({len(audited_files)} audited FFI files, {scanned_rs_files} .rs files scanned)."
)
PY
