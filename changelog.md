# Changelog

## v0.1.0-1
- Initial release of FuseVeil kernel-level VFS/FUSE storage visibility engine for ARM64 GKI (Linux 5.10 - 6.18).
- Implemented ARM64 4-byte atomic BL branch patching with multi-slot Tier-2 core `.text` linker alignment veneer pool (`raw-veneer`) and safe `synchronize_rcu_tasks()` unload.
- Implemented 8 VFS/FUSE hooks (`iterate_dir`, `filename_lookup`, `do_filp_open`, `do_mkdirat`, `do_mknodat`, `do_unlinkat`, `do_rmdir`, `do_renameat2`) with runtime `putname()` ownership detection for Linux 5.10–6.18 compatibility.
- Added Unicode 12.1 `Default_Ignorable_Code_Point` canonicalization, ASCII casefold matching, and built-in `Android/data` & `Android/obb` Unicode spoofing guard.
- Added freestanding ARM64 `fvctl` CLI (policy compiler, stealth root-only control client, and per-UID syscall probe runner).
- Added KernelSU/APatch built-in WebUI inspired by `XiaoTong6666/FuseHide` (Apache-2.0) featuring Home, Config (Global + Per-App), UID Probe, Settings (Miuix & Material 3), and Applied Snapshot Diff.
