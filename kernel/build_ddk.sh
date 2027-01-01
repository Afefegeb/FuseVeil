#!/usr/bin/env bash
set -euo pipefail

KMI="${1:-android13-5.15}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "[*] Building kshunt.ko + fuseveil.ko for ${KMI} via ghcr.io/ylarod/ddk:${KMI}"
docker run --rm \
  -v "${REPO_ROOT}:/work" \
  -w /work \
  "ghcr.io/ylarod/ddk:${KMI}" \
  bash -lc "export KDIR=\$KERNEL_SRC && \
    (cd core/kernel && make -f Makefile.ddk modules && llvm-strip -d kshunt.ko && mv kshunt.ko kshunt-${KMI}.ko) && \
    (cd kernel && make -f Makefile.ddk modules && llvm-strip -d fuseveil.ko && mv fuseveil.ko ${KMI}_arm64_fuseveil.ko)"

echo "[+] Built: ${REPO_ROOT}/core/kernel/kshunt-${KMI}.ko"
echo "[+] Built: ${SCRIPT_DIR}/${KMI}_arm64_fuseveil.ko"
