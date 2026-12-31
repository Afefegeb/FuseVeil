#!/usr/bin/env bash
set -euo pipefail

KMI="${1:-android13-5.15}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "[*] Building fuseveil.ko for ${KMI} via ghcr.io/ylarod/ddk:${KMI}"
docker run --rm \
  -v "${REPO_ROOT}:/work" \
  -w /work/kernel \
  "ghcr.io/ylarod/ddk:${KMI}" \
  bash -lc "export KDIR=\$KERNEL_SRC && make -f Makefile.ddk modules && llvm-strip -d fuseveil.ko && mv fuseveil.ko ${KMI}_arm64_fuseveil.ko"

echo "[+] Built: ${SCRIPT_DIR}/${KMI}_arm64_fuseveil.ko"
