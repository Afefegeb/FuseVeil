# FuseVeil

[简体中文 README](README_zh-CN.md)

**FuseVeil** is a kernel-level VFS/FUSE storage visibility module for **Android 12+ GKI (ARM64 Linux 5.10 – 6.18)**.

It enforces per-UID visibility rules for `/storage/emulated/<user>` and public `/storage/XXXX-XXXX` volumes directly inside the Linux kernel VFS layer, with a lightweight freestanding CLI and a built-in KernelSU / APatch WebUI.

## Highlights

- **Pure kernel VFS enforcement**: Operates directly on Linux VFS path resolution, file open, directory enumeration, and mutation paths with per-UID policy isolation.
- **ARM64 single-instruction branch patching**: Uses 4-byte atomic `B/BL` callsite patching with an automatic multi-slot **Tier-2 core `.text` linker alignment tail veneer (`raw-veneer`)** (`bti c; movz/movk×3 x16; br x16`) when module placement exceeds `±128MB`, plus `synchronize_rcu_tasks()` safe module unloading.
- **Flexible path visibility policy**:
  - First-level storage entries (e.g. `MT2`, `su`, `xinhao`) and nested relative paths (e.g. `Download/private`, keeping `Download` visible)
  - Global rules and per-package / per-UID rules (with multi-user `appId` support)
  - Optional hide-all mode with configurable exemptions for both primary emulated storage and public `XXXX-XXXX` volumes
  - **Unicode 12.1 `Default_Ignorable_Code_Point`** canonicalization and ASCII case-insensitive matching
  - Built-in **`Android/data` & `Android/obb` Unicode ignorable-character guard**
  - **Mutation semantics guard** (`mkdir`, `mknod`, `open(O_CREAT|O_EXCL|O_TRUNC)`, `unlink`, `rmdir`, `rename`) for consistent non-existence behavior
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
# Run host unit tests, ARM64 veneer disassembly check, and freestanding ARM64 fvctl build
bash tests/run_tests.sh

# Build fuseveil.ko locally for a specific GKI KMI using Docker DDK
bash kernel/build_ddk.sh android13-5.15
```

## Companion Project

- **[fgetpriority](https://github.com/Afefegeb/fgetpriority)** — A companion ARM64 kernel module (GKI `5.10 – 6.18` + experimental non-GKI `.kpm`) for per-caller UID visibility filtering on `getpriority`, `setpriority`, `ioprio_get`, and `ioprio_set`, featuring `isolatedProcess` (`90000..99999`) & `SDK Sandbox` (`20000..29999`) host attribution and native zero-polling **HMA-OSS** auto-sync.
  - `FuseVeil` focuses strictly on **shared-storage VFS/FUSE visibility**, while `fgetpriority` focuses strictly on **UID priority syscalls**. Their control channels, hook points, and Tier-2 `raw-veneer` slots are completely orthogonal and run side-by-side with **HMA-OSS** with zero conflict.

## Licensing & Attribution

- **Kernel Module (`kernel/`)**: Licensed under **GPL-2.0-only** ([LICENSE](LICENSE)).
- **Shared UAPI Header (`include/fuseveil_uapi.h`)**: Dual-licensed under **GPL-2.0-only OR Apache-2.0**.
- **Userspace CLI & WebUI (`tools/`, `module/webroot/`)**: Licensed under **Apache-2.0** ([THIRD_PARTY_LICENSES/APACHE-2.0.txt](THIRD_PARTY_LICENSES/APACHE-2.0.txt)).
- **Attribution**: FuseVeil's WebUI layout, dual Miuix/Material 3 visual styles, policy configuration model, and probe workflow are adapted from and inspired by [`XiaoTong6666/FuseHide`](https://github.com/XiaoTong6666/FuseHide) (Copyright © 2026 XiaoTong6666, Apache License 2.0). See [NOTICE](NOTICE) for full details.
