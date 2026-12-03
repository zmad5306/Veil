#!/usr/bin/env bash
set -euo pipefail

# Audit Veil Rust source files to ensure `unsafe` code and `allow(unsafe_code)`
# overrides only appear inside explicitly audited FFI / memory-pinning / sandbox
# modules (HLR §4, §5; Issue #3).

AUDITED_PATH_REGEX='^(crates/veil-crypto/src/memory\.rs|crates/veil-sandbox/.*)$'
violations=0

while IFS= read -r -d '' file; do
  rel="${file#./}"
  if [[ "$rel" =~ $AUDITED_PATH_REGEX ]]; then
    continue
  fi

  # Strip pure comment lines (//, ///, //!) before scanning for unsafe attributes or blocks.
  if grep -nE '^[[:space:]]*[^/]' "$file" \
    | grep -E '(#!?\[[[:space:]]*allow\([^]]*unsafe_code|\bunsafe[[:space:]]*(\{|fn\b|impl\b|trait\b|extern\b))' \
    >/dev/null 2>&1; then
    echo "ERROR: Unaudited unsafe code or unsafe_code exemption found in ${rel}:" >&2
    grep -nE '^[[:space:]]*[^/]' "$file" \
      | grep -E '(#!?\[[[:space:]]*allow\([^]]*unsafe_code|\bunsafe[[:space:]]*(\{|fn\b|impl\b|trait\b|extern\b))' >&2
    violations=$((violations + 1))
  fi
done < <(find ./crates -type f -name '*.rs' -print0)

if [ "$violations" -gt 0 ]; then
  echo "Unsafe-code audit failed with ${violations} violating file(s)." >&2
  exit 1
fi

echo "Unsafe-code audit passed: zero unaudited unsafe blocks or exemptions outside audited FFI modules."
