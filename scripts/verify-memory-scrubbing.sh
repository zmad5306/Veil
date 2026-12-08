#!/usr/bin/env bash
set -euo pipefail

# Automated memory-scrubbing & Valgrind verification suite for `veil-crypto` (Issue #9, HLR §7).
#
# Reproducible single-command Linux verification:
#   make verify-memory
#   # or directly:
#   bash scripts/verify-memory-scrubbing.sh
#
# Pass/Fail Criteria:
#   1. Calibration self-test (`--self-test-detect-leak`) MUST exit with code 2, proving
#      the `/proc/self/mem` scanner catches unzeroized freed heap bytes (zero false negatives).
#   2. Native Linux memory-scrubbing audit (`--mode=full-scan`) MUST exit with code 0:
#      - `mlock` + `MADV_DONTDUMP` active under `MemoryLockPolicy::Required`
#      - Positive control: every live key/metadata/plaintext sentinel detected while active
#      - Post-purge/drop: 0 residual sentinel bytes across heap, anonymous, and data mappings
#   3. Valgrind `memcheck` audit (`--mode=valgrind`) MUST exit with code 0 and report:
#      - `ERROR SUMMARY: 0 errors from 0 contexts` (zero uninitialized reads / invalid accesses)
#      - `definitely lost: 0 bytes in 0 blocks`
#      - `indirectly lost: 0 bytes in 0 blocks`
#      - `possibly lost: 0 bytes in 0 blocks`
#      - Zero `veil_crypto` frames in any Valgrind loss record (zero secret memory leaks)
#   4. Integration test suite (`memory_scrub_verification`) MUST pass.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: Memory-scrubbing verification requires Linux (/proc/self/mem + Valgrind)." >&2
  echo "Hint: Run inside the isolated Linux + Valgrind dev container via 'make dev-shell'." >&2
  exit 1
fi

for cmd in cargo valgrind; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required tool '$cmd' is not installed on PATH." >&2
    exit 1
  fi
done

VALGRIND_LOG="$(mktemp "${TMPDIR:-/tmp}/veil-valgrind-memcheck.XXXXXX.log")"
cleanup() {
  rm -f "${VALGRIND_LOG}"
}
trap cleanup EXIT

echo "========================================================================"
echo "Veil Memory-Scrubbing & Valgrind Verification Suite (Issue #9 / HLR §7)"
echo "========================================================================"
echo "Host OS:   $(uname -srm)"
echo "Valgrind:  $(valgrind --version)"
echo "Cargo:     $(cargo --version)"
echo ""

echo "[Step 1/4] Building veil-crypto memory-scrubbing verification harness..."
cargo build --locked -p veil-crypto --example memory_scrub_harness

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
HARNESS_BIN="${TARGET_DIR}/debug/examples/memory_scrub_harness"
if [[ ! -x "${HARNESS_BIN}" ]]; then
  echo "ERROR: Expected compiled harness binary at '${HARNESS_BIN}'." >&2
  exit 1
fi
echo ""

echo "[Step 2/4] Calibrating /proc/self/mem scanner (intentional freed-heap leak check)..."
set +e
"${HARNESS_BIN}" --self-test-detect-leak
calib_rc=$?
set -e
if [[ "${calib_rc}" -ne 2 ]]; then
  echo "FAIL: Calibration self-test expected exit code 2 (residual sentinel detected), got ${calib_rc}." >&2
  exit 1
fi
echo "  [PASS] Scanner calibration verified: unzeroized freed heap bytes reliably detected (exit 2)."
echo ""

echo "[Step 3/4] Running native Linux memory-pinning & sentinel-scrubbing audit..."
"${HARNESS_BIN}" --mode=full-scan
echo ""

echo "[Step 4/4] Running Valgrind memcheck (zero uninitialized reads, zero secret leaks)..."
valgrind \
  --tool=memcheck \
  --leak-check=full \
  --show-leak-kinds=all \
  --errors-for-leak-kinds=definite,indirect,possible \
  --track-origins=yes \
  --error-exitcode=101 \
  --log-file="${VALGRIND_LOG}" \
  "${HARNESS_BIN}" --mode=valgrind

echo ""
echo "--- Valgrind Summary ---"
grep -E 'HEAP SUMMARY|in use at exit|total heap usage|LEAK SUMMARY|definitely lost|indirectly lost|possibly lost|still reachable|suppressed:|ERROR SUMMARY' "${VALGRIND_LOG}" || true
echo "------------------------"

# Enforce explicit Valgrind pass/fail criteria.
if ! grep -q 'ERROR SUMMARY: 0 errors from 0 contexts' "${VALGRIND_LOG}"; then
  echo "FAIL: Valgrind reported memory errors (see full log below):" >&2
  cat "${VALGRIND_LOG}" >&2
  exit 1
fi

for leak_pattern in \
  'definitely lost: 0 bytes in 0 blocks' \
  'indirectly lost: 0 bytes in 0 blocks' \
  'possibly lost: 0 bytes in 0 blocks'; do
  if ! grep -q "${leak_pattern}" "${VALGRIND_LOG}"; then
    echo "FAIL: Valgrind leak check failed (missing '${leak_pattern}'):" >&2
    cat "${VALGRIND_LOG}" >&2
    exit 1
  fi
done

if grep -Eq '(at|by) 0x[0-9A-Fa-f]+:.*veil_crypto' "${VALGRIND_LOG}"; then
  echo "FAIL: Valgrind reported allocations referencing 'veil_crypto' stack frames still alive at exit:" >&2
  cat "${VALGRIND_LOG}" >&2
  exit 1
fi

echo ""
echo "[Bonus] Running veil-crypto memory-scrubbing integration tests..."
cargo test --locked -p veil-crypto --test memory_scrub_verification

echo ""
echo "========================================================================"
echo "PASS: All memory-scrubbing and Valgrind verification checks succeeded!"
echo "  - Calibration self-test:        PASS (freed-heap leak detected)"
echo "  - Native /proc/self/mem scan:   PASS (0 residual sentinel bytes)"
echo "  - OS pinning (mlock/dontdump):  PASS (MemoryLockPolicy::Required)"
echo "  - Valgrind memcheck errors:     PASS (0 errors, 0 uninit reads)"
echo "  - Valgrind secret leak audit:   PASS (0 lost, 0 veil_crypto reachable)"
echo "  - Integration test suite:       PASS"
echo "========================================================================"
