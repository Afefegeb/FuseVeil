#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/tests/bin"
mkdir -p "${OUT_DIR}"

echo "[1/5] Building & running policy + Unicode 12.1 unit tests..."
gcc -std=gnu11 -O2 -Wall -Wextra -Werror \
  -o "${OUT_DIR}/test_policy_and_unicode" \
  "${ROOT_DIR}/tests/test_policy_and_unicode.c"
"${OUT_DIR}/test_policy_and_unicode"

echo "[2/5] Building & running ARM64 veneer encoding unit tests..."
gcc -std=gnu11 -O2 -Wall -Wextra -Werror \
  -o "${OUT_DIR}/test_arm64_veneer" \
  "${ROOT_DIR}/tests/test_arm64_veneer.c"
"${OUT_DIR}/test_arm64_veneer" "${OUT_DIR}/veneer.bin"

echo "[3/5] Disassembling emitted ARM64 veneer with aarch64-linux-gnu-objdump..."
DISASM="$(aarch64-linux-gnu-objdump -D -b binary -m aarch64 "${OUT_DIR}/veneer.bin")"
echo "${DISASM}"
grep -qE "(bti[[:space:]]+c|hint[[:space:]]+#0x22)" <<< "${DISASM}"
grep -qE "(mov|movz)[[:space:]]+x16,[[:space:]]+#0x4568" <<< "${DISASM}"
grep -qE "movk[[:space:]]+x16,[[:space:]]+#0x8123,[[:space:]]+lsl[[:space:]]+#16" <<< "${DISASM}"
grep -qE "movk[[:space:]]+x16,[[:space:]]+#0xffc0,[[:space:]]+lsl[[:space:]]+#32" <<< "${DISASM}"
grep -qE "movk[[:space:]]+x16,[[:space:]]+#0xffff,[[:space:]]+lsl[[:space:]]+#48" <<< "${DISASM}"
grep -qE "br[[:space:]]+x16" <<< "${DISASM}"
echo "[PASS] ARM64 veneer disassembly verified!"

echo "[4/5] Cross-compiling freestanding ARM64 fvctl..."
aarch64-linux-gnu-gcc -ffreestanding -nostdlib -static -fno-pie -no-pie -Os \
  -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
  -fno-unwind-tables -Wl,--build-id=none -Wl,-z,noexecstack \
  -Wall -Wextra -Werror \
  -o "${OUT_DIR}/fvctl_arm64" \
  "${ROOT_DIR}/tools/fvctl.c"
ls -lh "${OUT_DIR}/fvctl_arm64"
file "${OUT_DIR}/fvctl_arm64" || true
echo "[PASS] Freestanding ARM64 fvctl compiled cleanly!"

echo "[5/5] Checking shell scripts and WebUI JS syntax..."
for s in "${ROOT_DIR}"/module/*.sh "${ROOT_DIR}"/module/scripts/*.sh; do
  sh -n "${s}"
  echo "[PASS] sh -n $(basename "${s}")"
done
bash -n "${ROOT_DIR}/kernel/build_ddk.sh"
echo "[PASS] bash -n build_ddk.sh"
if command -v node >/dev/null 2>&1; then
  node --input-type=module --check < "${ROOT_DIR}/module/webroot/app.js"
  node --input-type=module --check < "${ROOT_DIR}/module/webroot/assets/kernelsu.js"
  echo "[PASS] node --input-type=module --check (app.js & kernelsu.js)"
fi

rm -rf "${OUT_DIR}"
echo "=== ALL TESTS PASSED ==="
