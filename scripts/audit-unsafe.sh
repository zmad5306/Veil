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

is_audited_file() {
  local candidate="$1"
  local allowed
  for allowed in "${AUDITED_FILES[@]}"; do
    if [[ "$candidate" == "$allowed" ]]; then
      return 0
    fi
  done
  return 1
}

violations=0

while IFS= read -r -d '' file; do
  rel="${file#./}"
  if is_audited_file "$rel"; then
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

echo "Unsafe-code audit passed: zero unaudited unsafe blocks or exemptions outside explicit allowlist (${#AUDITED_FILES[@]} audited FFI files)."
