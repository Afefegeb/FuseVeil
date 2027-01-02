# FuseVeil

[简体中文 README](README_zh-CN.md)

**FuseVeil** is a kernel-level VFS/FUSE storage visibility module for **Android 12+ GKI (ARM64 Linux 5.10 – 6.18)**, built on top of the shared **[KShunt](https://github.com/Afefegeb/KShunt)** kernel hook hub.

It enforces per-UID visibility rules for `/storage/emulated/<user>` and public `/storage/XXXX-XXXX` volumes directly inside the Linux kernel VFS layer, with a lightweight freestanding CLI and a built-in KernelSU / APatch WebUI.

## Highlights

- **Pure kernel VFS enforcement**: Operates directly on Linux VFS path resolution, file open, directory enumeration, and mutation paths with per-UID policy isolation.
- **Powered by [KShunt](https://github.com/Afefegeb/KShunt) (bundled single-ZIP, zero extra dependencies)**:
  - Ships prebuilt multi-KMI `kshunt.ko` inside the standalone `FuseVeil` module ZIP — no third hub ZIP required.
  - Runtime `kallsyms` binding (`ksh_hub_api_v1`) with zero compile-time `Module.symvers` / `CONFIG_MODVERSIONS` coupling and full Clang CFI / kCFI (`__nocfi`) + hardware BTI (`32B` dual forward-veneer + `bti c; B` return relay) safety.
  - Multiplexes overlapping VFS hooks (`iterate_dir`, `user_path_at`, `filename_lookup`, `do_filp_open`, `path_openat`, `vfs_getattr`/`vfs_getattr_nosec`) and generic dynamic chains (`do_sys_open`, `do_sys_openat2`) via KShunt v2.0.0's priority-sorted RCU chains, with unified 64-slot Tier-2 veneer pooling, nofault lazy-page uaccess safety, serialized boot loading (`flock` + highest-version hub selection), anti-bootloop `.boot_guard` protection, and split pre/post non-blocking hot `rmmod` / hot-reload.
- **Pure-kernel `isolatedProcess` (`90000..99999`) host attribution**:
  - Automatically attributes isolated child processes back to their host `appId` via KShunt's kernel-side Zygote stream + VMA attribution service, closing host-to-isolated `dirfd` storage-hiding bypasses even when installed standalone.
- **Flexible path visibility policy**:
  - First-level storage entries (e.g. `MT2`, `su`, `xinhao`) and nested relative paths (e.g. `Download/private`, keeping `Download` visible)
  - Global rules and per-package / per-UID rules (with multi-user `appId` support)
  - Optional hide-all mode with configurable exemptions for both primary emulated storage and public `XXXX-XXXX` volumes
  - **Unicode 12.1 `Default_Ignorable_Code_Point`** canonicalization and ASCII case-insensitive matching
  - Built-in **`Android/data` & `Android/obb` Unicode ignorable-character guard**
  - **Mutation semantics guard** (`mkdir`, `mknod`, `open(O_CREAT|O_EXCL|O_TRUNC)`, `unlink`, `rmdir`, `rename`), FUSE timing mask (`timing_mask`), and `st_nlink` consistency
- **Root-only binary control channel**: Atomically swaps RCU-published policy blobs and supports live applied-snapshot readback without creating `/proc`, `/sys`, or `/dev` entries.
- **KernelSU / APatch built-in WebUI**: Four-tab workflow (**Home / Config / Probe / Settings**), Miuix & Material 3 dual styles, live **Draft vs. Applied Kernel Snapshot Diff**, and **UID-impersonated syscall Probe** (`fvctl probe`).
- **Focused scope**: Strictly scoped to shared storage visibility; does not modify `/proc/maps`, mount tables, `uname`, `SELinux`, or `/system`.

## Supported GKI KMIs (GitHub Actions DDK Matrix)

- `android12-5.10`, `android13-5.10`
- `android13-5.15`, `android14-5.15`
- `android14-6.1`
- `android15-6.6`
- `android16-6.12`
- `android17-6.18`

## Build & Test

```bash
# Clone with the KShunt core/ submodule
git clone --recursive https://github.com/Afefegeb/FuseVeil.git
cd FuseVeil

# Run host unit tests, ARM64 veneer disassembly check, and freestanding ARM64 fvctl build
bash tests/run_tests.sh
bash core/tests/run_tests.sh

# Build kshunt.ko + fuseveil.ko locally for a specific GKI KMI using Docker DDK
bash kernel/build_ddk.sh android13-5.15
```

## Ecosystem & Companion Projects

- **[KShunt](https://github.com/Afefegeb/KShunt)** — Shared ARM64 GKI 2.0 kernel hook hub (`core/` submodule, bundled automatically inside the release ZIP) providing the unified 32-slot BTI-safe veneer pool, 4-slot priority RCU VFS chain multiplexer, pure-kernel `isolatedProcess` attribution service, and serialized highest-version boot loader.
- **[fgetpriority](https://github.com/Afefegeb/fgetpriority)** — Companion ARM64 kernel module for per-caller UID visibility filtering on `getpriority`, `setpriority`, `ioprio_get`, `ioprio_set`, and `/sys/fs/cgroup/uid_<n>`, with native zero-polling **HMA-OSS** auto-sync.
  - Both `FuseVeil` and `fgetpriority` run identically whether installed standalone or side-by-side: they share one `kshunt.ko` instance at runtime with zero hook conflicts, zero double-patching, and independent hot-reload / `rmmod` support alongside **HMA-OSS**.

## Licensing & Attribution

- **Kernel Module (`kernel/`) & KShunt Core (`core/`)**: Licensed under **GPL-2.0-only** ([LICENSE](LICENSE)).
- **Shared UAPI Header (`include/fuseveil_uapi.h`)**: Dual-licensed under **GPL-2.0-only OR Apache-2.0**.
- **Userspace CLI & WebUI (`tools/`, `module/webroot/`)**: Licensed under **Apache-2.0** ([THIRD_PARTY_LICENSES/APACHE-2.0.txt](THIRD_PARTY_LICENSES/APACHE-2.0.txt)).
- **Attribution**: FuseVeil's WebUI layout, dual Miuix/Material 3 visual styles, policy configuration model, and probe workflow are adapted from and inspired by [`XiaoTong6666/FuseHide`](https://github.com/XiaoTong6666/FuseHide) (Copyright © 2026 XiaoTong6666, Apache License 2.0). See [NOTICE](NOTICE) for full details.
