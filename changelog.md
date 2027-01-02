# Changelog

## v0.2.1 (versionCode 12)

### 中文说明
> **升级提示**：本次更新升级内置共享内核底座至 **[KShunt](https://github.com/Afefegeb/KShunt) `v2.0.0`**（ABI `v4` / build `200`）。由于**软重启不会卸载已加载到内存中的 `kshunt.ko`**，更新后请执行**完整重启（硬重启）**以激活全部新底座修复与零阻塞热卸载能力（兼容热覆盖旧版 ABI v2/v3 底座自动回退，但新底座修复需硬重启或临时 Root 依次 `rmmod fuseveil fgetpriority kshunt` 重载后生效）。

- **修复高版本设备（`android16-6.12` / Android 17）懒分配匿名页与重复读取侧信道误报**：
  - 将 `kernel/fv_hooks.c` 中全部用户态路径读取切换为 KShunt `v2.0.0` 零缺页原语 `ksh_strncpy_from_user_nofault()`（`pagefault_disable()` 保护），彻底消除抢读未驻留懒分配匿名页导致的 `mincore()` 翻转侧信道；
  - 对未配置规则的普通应用（`interest == 1`）在 `user_path_at` 入口直接跳过 `syscall 45`（`__NR_truncate`），并将快路径判定收窄为仅对真实 `Default_Ignorable` 码点或含 `/` 的超长路径升级读取，消除普通中文路径与随机二进制探针引发的多重读取及 `kmalloc`/`kern_path` 时延毛刺。
- **根治阻塞型 `open()`（如高通 `port-bridge` / `fifo_open`）导致的热 `rmmod` 永久卡死**：
  - 配合 KShunt `v2.0.0` 的 Split Pre/Post `node->inflight` 与 `1→0` 有界非阻塞回收，全面消除 `user_path_at`、`path_openat`、`do_sys_open`、`do_sys_openat2` 跨 `orig_fn()` 的 `priv` 持有，即使系统存在永久阻塞在字符设备或 FIFO 上的进程，叶子模块热更新/热卸载依然毫秒级排空。
- **迁移 `do_sys_open` / `do_sys_openat2` 至 KShunt `v2.0.0` 通用动态符号链（`priority = 10`）**：
  - 释放 2 个独占 raw hook（仅余 5 个写操作独占钩子），支持与姊妹项目 **[fgetpriority](https://github.com/Afefegeb/fgetpriority)**（`priority = 20`）零冲突共享 `do_sys_open` / `do_sys_openat2`（解决 `android13-5.15` ThinLTO 内联 `do_filp_open` 后的协同拦截）；遇到旧版 ABI v2/v3 底座自动无缝回退。
- **5.15 ThinLTO `/storage/emulated/0` `st_nlink` 缩减透明补齐**：
  - 随 KShunt `v2.0.0` 在 `KSH_VFS_GETATTR` 内置的 `vfs_statx + security_inode_getattr` 兜底自动生效，无需额外配置。
- **底座扩容**：随 KShunt `v2.0.0` 获得 64 槽共享 Veneer 池与动态链容量扩展（全 8 路 GKI `5.10–6.18` QEMU 真核 CI 验证通过）。

### English
> **Upgrade Note**: This release upgrades the bundled **[KShunt](https://github.com/Afefegeb/KShunt)** hub to **`v2.0.0`** (ABI `v4` / build `200`). Because a **soft reboot does not unload an in-RAM `kshunt.ko`**, please perform a **full reboot (hard reboot)** after updating to activate all hub fixes and non-blocking hot-reload (graceful fallback on ABI v2/v3 hubs is preserved until reboot).

- **Fixed Lazy-Page & Multi-Read False Positives on Android 16/17 (`6.12` / `6.18`)**:
  - Replaced all userspace path reads in `kernel/fv_hooks.c` with KShunt `v2.0.0`'s zero-fault `ksh_strncpy_from_user_nofault()`, keeping untouched lazy-allocated anonymous pages unmapped (`mincore() == 0`);
  - Skipped `syscall 45` (`__NR_truncate`) on unruled apps (`interest == 1`) in `fv_vfs_user_path_pre` and narrowed the 127B fast filter to genuine `Default_Ignorable` code points or path-like strings containing `/`, eliminating redundant reads and timing jitter on CJK paths and binary probes.
- **Fixed `rmmod` Hang Caused by Blocking `open()` Daemons (e.g. Qualcomm `port-bridge` / `fifo_open`)**:
  - Paired with KShunt `v2.0.0` split pre/post `node->inflight` and non-blocking `1→0` deferred detach by keeping `ctx->priv` / `f->priv == NULL` across all `user_path_at`, `path_openat`, `do_sys_open`, and `do_sys_openat2` calls.
- **Migrated `do_sys_open` / `do_sys_openat2` onto KShunt `v2.0.0` Generic Dynamic Symbol Chains (`priority = 10`)**:
  - Frees 2 exclusive raw hooks (leaving only 5 mutation hooks) so sibling modules like **[fgetpriority](https://github.com/Afefegeb/fgetpriority)** (`priority = 20`) can share `do_sys_open*` cleanly on ThinLTO kernels, with automatic raw-hook fallback on ABI v2/v3 hubs.
- **Transparent `st_nlink` Fix on `5.15` ThinLTO & 64-Slot Veneer Pool**:
  - Inherits KShunt `v2.0.0`'s `vfs_statx` fallback in `KSH_VFS_GETATTR`, 64-slot shared veneer pool, and dynamic chain scaling (8-KMI `5.10–6.18` QEMU verified).

## v0.2.0 (versionCode 11)

### 中文说明
> **升级提示**：本次更新将底层架构切换至共享内核钩子底座 **[KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0`**（build `104`）。由于**软重启不会卸载已加载到内存中的内核模块**，更新后请执行**完整重启（硬重启）**以加载新版底座并激活全部特性（临时 Root 用户若内存中已加载旧版 `kshunt.ko`，可先依次执行 `rmmod fuseveil fgetpriority kshunt` 再重新加载；若从极早期 `v0.1.8` 之前版本升级，请直接完整重启，勿热覆盖）。本次安装包内置严格 KMI 校验与 `.boot_guard` 防卡开机熔断保护，正常升级无变砖风险。

- **底层换座：接入共享内核钩子底座 [KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0`（单包内置、零额外安装）**：
  - 将 ARM64 原子分支热补丁、32 槽 BTI 安全 Veneer 池（突破 `±128MB` 跳转限制）、6 钩子优先级 RCU 共享 VFS 链与纯内核 `isolatedProcess` 归属抽离为独立开源底座 **[KShunt](https://github.com/Afefegeb/KShunt)**（已通过 8 路 GKI `5.10–6.18` 真实内核 QEMU 验证，全链路 `noinline __nocfi` 加固 Linux 6.1+ kCFI / 5.10 Clang CFI）；
  - **单包内置免折腾**：8 路预编译 `kshunt.ko` 已随本模块打包，无需额外刷入第三方底座；多模块并存时开机通过 `flock` 串行加载并自动优选最高版本 `kshunt.ko`（含 `.boot_guard` 防循环重启熔断），支持与姊妹项目 **[fgetpriority](https://github.com/Afefegeb/fgetpriority)** 共享单份底座、零 VFS 钩子冲突、任意顺序 0 ms 安全热重载，并可与 **HMA-OSS** 无缝组合使用。
- **6 条共享 VFS 链 + 7 条独占钩子精简架构**：
  - `iterate_dir`、`user_path_at`、`filename_lookup`、`do_filp_open`、`path_openat`、`vfs_getattr` / `vfs_getattr_nosec` 全部接入 KShunt 共享 VFS 复用链（`priority = 10`），与 `fgetpriority` 的 cgroup / `/data` 隐藏及父目录元数据对齐完全兼容，零 callsite 抢占冲突；
  - 独占 Raw 钩子由 10 条精简至 7 条，每个槽位配备独立 per-CPU 在途计数器，彻底消除高负载下热 `rmmod` 排空活锁风险；
  - 兼容 ABI v2 旧版底座（`abi_ver < 3` 时自动回退前 5 条共享链并提示，不引发加载失败）。
- **新增纯内核态 `isolatedProcess`（`90000..99999`）宿主归属**：
  - 通过 KShunt 内核态 Zygote 旁听与 VMA 补扫服务，自动将隔离进程映射回宿主 `appId`，堵住宿主传递 `dirfd` 给隔离进程绕过存储隐藏的缺口；
  - 新增 `fvctl sync-iso` 与单实例轻量后台监听 `watch-iso`，即使单装 FuseVeil 也能实时同步 `packages.list` 与 `system_server` PID，单装与双装体验一致。
- **运行观测与兼容性细节**：
  - `fvctl status` 接入 `ksh_api_get_stats()` 实时展示当前活跃 Veneer 槽位数（`veneer_slots`），WebUI 首页标注 KShunt 托管状态；
  - 加固 `fv_call_putname()` 为 `noinline __nocfi`，消除跨模块间接调用在 CFI/kCFI 内核上的潜在异常；
  - CI 打包 ZIP 文件名附带短 Commit Hash 便于版本追溯。

### English
> **Upgrade Note**: This release migrates FuseVeil onto the shared kernel hook hub **[KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0`** (build `104`). Because a **soft reboot does not unload kernel modules already in RAM**, please perform a **full reboot (hard reboot)** after updating to activate the new hub and all features (temporary-root users upgrading over an older in-RAM hub may alternatively `rmmod fuseveil fgetpriority kshunt` before reloading; if upgrading from an early pre-`v0.1.8` build, reboot directly rather than hot-installing). Strict KMI verification and `.boot_guard` anti-bootloop protection are bundled to keep upgrades safe.

- **New Foundation: Powered by [KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0` (Bundled Single-ZIP, Zero Extra Dependencies)**:
  - Extracts ARM64 atomic branch patching, the shared 32-slot BTI-safe Tier-2 veneer pool (`> ±128MB` reach), 6-hook priority RCU VFS multiplexing, and pure-kernel `isolatedProcess` attribution into the open-source **[KShunt](https://github.com/Afefegeb/KShunt)** hub (verified across 8-KMI `5.10–6.18` real-kernel QEMU tests with full `noinline __nocfi` hardening for Linux 6.1+ kCFI and 5.10 Clang CFI);
  - **Zero-hassle standalone ZIP**: prebuilt 8-KMI `kshunt.ko` binaries are bundled directly inside the FuseVeil ZIP; when installed alongside sibling modules such as **[fgetpriority](https://github.com/Afefegeb/fgetpriority)**, `kshunt_boot.sh` serializes loading via `flock`, auto-selects the highest-version `kshunt.ko` with `.boot_guard` protection, and enables zero-conflict coexistence and independent 0 ms hot-reload alongside **HMA-OSS**.
- **6 Shared VFS Hooks + 7 Exclusive Raw Hooks**:
  - Migrates `iterate_dir`, `user_path_at`, `filename_lookup`, `do_filp_open`, `path_openat`, and `vfs_getattr`/`vfs_getattr_nosec` into KShunt's priority-sorted RCU chain (`priority = 10`), eliminating callsite conflicts with `fgetpriority`'s cgroup and `/data` hooks;
  - Slims exclusive raw hooks from 10 down to 7 with independent per-slot per-CPU inflight counters, eliminating sequential drain livelocks on hot `rmmod`;
  - Retains graceful fallback on ABI v2 hubs (`abi_ver < 3` registers the first 5 shared hooks with a warning instead of failing `insmod`).
- **Pure-Kernel `isolatedProcess` (`90000..99999`) Host Attribution**:
  - Uses KShunt's kernel Zygote stream + VMA attribution service to map isolated processes back to their host `appId`, closing host-to-isolated `dirfd` storage-hiding bypasses;
  - Adds `fvctl sync-iso` and a lightweight single-instance `watch-iso` listener so standalone FuseVeil stays in sync with `packages.list` and `system_server` restarts identically to dual-install setups.
- **Observability & Hardening**:
  - Wires `fvctl status` `veneer_slots` to live `ksh_api_get_stats()` (`active_veneers`) and displays KShunt hosted status in WebUI;
  - Hardens `fv_call_putname()` with `noinline __nocfi` for CFI/kCFI safety and appends short commit hashes to packaged CI ZIP names.

## v0.1.0-1
- Initial release of FuseVeil kernel-level VFS/FUSE storage visibility engine for ARM64 GKI (Linux 5.10 - 6.18).
- Implemented ARM64 4-byte atomic BL branch patching with multi-slot Tier-2 core `.text` linker alignment veneer pool (`raw-veneer`) and safe `synchronize_rcu_tasks()` unload.
- Implemented 8 VFS/FUSE hooks (`iterate_dir`, `filename_lookup`, `do_filp_open`, `do_mkdirat`, `do_mknodat`, `do_unlinkat`, `do_rmdir`, `do_renameat2`) with runtime `putname()` ownership detection for Linux 5.10–6.18 compatibility.
- Added Unicode 12.1 `Default_Ignorable_Code_Point` canonicalization, ASCII casefold matching, and built-in `Android/data` & `Android/obb` Unicode spoofing guard.
- Added freestanding ARM64 `fvctl` CLI (policy compiler, stealth root-only control client, and per-UID syscall probe runner).
- Added KernelSU/APatch built-in WebUI inspired by `XiaoTong6666/FuseHide` (Apache-2.0) featuring Home, Config (Global + Per-App), UID Probe, Settings (Miuix & Material 3), and Applied Snapshot Diff.
