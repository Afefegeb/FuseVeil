# FuseVeil

[🇺🇸 English README](README.md)

**FuseVeil** 是面向 **Android 12+ 原厂 GKI（ARM64 Linux 5.10 – 6.18）** 的内核级 VFS/FUSE 存储可见性模块，基于共享内核基础设施 **[KShunt](https://github.com/Afefegeb/KShunt)** 构建。

FuseVeil 在 Linux 内核 VFS 层按调用者 UID 实施 `/storage/emulated/<user>` 与外置卷 `/storage/XXXX-XXXX` 的路径可见性策略，并配套独立的轻量控制工具与 KernelSU / APatch 内置 WebUI。

## 核心特性

- **内核 VFS 层策略执行**：直接在路径解析、文件打开、目录枚举与目录变更链路上按调用者 UID 实施过滤，天然保持多 UID 视图隔离。
- **基于 [KShunt](https://github.com/Afefegeb/KShunt) 共享内核底座（单包内置，零额外生态依赖）**：
  - 发行版单包已内置多 KMI `kshunt.ko`，无需用户手动安装额外底座模块；多模块并存时开机通过文件锁自动优选加载最高版本 `kshunt.ko`（全系统仅加载一次）。
  - 采用运行时 `kallsyms` 无链接发现（`ksh_hub_api_v1`），彻底免疫跨 `.ko` `CONFIG_MODVERSIONS` CRC 失配；全链路 `__nocfi` 包装兼容 Clang CFI / kCFI，32B 双用途跳板（前向跳板 + `bti c; B` 返回中继）全面兼容硬件 BTI 与 `±128MB` 以外模块区。
  - 6 个重叠 VFS 钩子（`iterate_dir`、`user_path_at`、`filename_lookup`、`do_filp_open`、`path_openat`、`vfs_getattr`/`vfs_getattr_nosec`）与 `do_sys_open` / `do_sys_openat2` 通用动态链通过 KShunt v2.0.0 优先级 RCU 链统一复用，独享钩子共享全局 64 槽 Veneer 池，采用零缺页 `nofault` 用户态读取避免懒分配页侧信道，并内置 `.boot_guard` 防循环重启熔断与 Pre/Post 拆分无阻塞安全热卸载/热重载。
- **纯内核 `isolatedProcess`（`90000..99999`）宿主归属**：
  - 通过 KShunt 内核态 Zygote 旁听与 VMA 补扫服务，自动将隔离进程映射回宿主 `appId`，即使单装 FuseVeil 也能有效堵住宿主传递 `dirfd` 给隔离进程绕过存储隐藏的缺口。
- **灵活的路径可见性策略**：
  - 支持主存储 `/storage/emulated/<user>` 与外置卷 `/storage/XXXX-XXXX` 的一级目录及嵌套相对路径（如 `Download/private`，父目录保持可见）
  - 支持全局规则与应用专属规则（兼容工作资料/应用分身跨用户 `appId` 匹配）
  - 支持主存储与外置存储独立配置的全隐藏模式与可见豁免列表
  - 支持 **Unicode 12.1 `Default_Ignorable_Code_Point`** 规范化与 ASCII 大小写折叠匹配
  - 内置 **`Android/data` 与 `Android/obb` Unicode 可忽略字符防护**
  - 支持目录/文件变更操作（`mkdir`/`mknod`/`open(O_CREAT|O_EXCL|O_TRUNC)`/`unlink`/`rmdir`/`rename`）的一致性错误语义处理、FUSE 时序掩码（`timing_mask`）与目录 `st_nlink` 一致性修正
- **Root 专用控制通道**：原子 RCU 切换不可变二进制策略快照，支持回读当前生效快照，不创建 `/proc`、`/sys` 或 `/dev` 节点。
- **KernelSU / APatch 内置 WebUI**：四页式交互（**首页 / 配置 / 探测 / 设置**）、Miuix 与 Material 3 双视觉风格、**草稿 vs 内核已应用快照 Diff**，以及支持切换任意目标 UID 实测系统调用的 **Probe 工具**。
- **专注边界**：仅处理共享存储可见性，不涉及 `/proc/maps`、挂载表、`uname`、`SELinux` 或 `/system`。

## 支持的 GKI KMI（8 路 DDK CI）

`android12-5.10` · `android13-5.10` · `android13-5.15` · `android14-5.15` · `android14-6.1` · `android15-6.6` · `android16-6.12` · `android17-6.18`

## 本地验证与构建

```bash
# 含 KShunt 子模块递归克隆
git clone --recursive https://github.com/Afefegeb/FuseVeil.git
cd FuseVeil

# 运行宿主机单测、ARM64 跳板反汇编验证与 freestanding ARM64 fvctl 交叉编译
bash tests/run_tests.sh
bash core/tests/run_tests.sh

# 使用 Docker DDK 编译指定 KMI 的 kshunt.ko 与 fuseveil.ko
bash kernel/build_ddk.sh android13-5.15
```

## 生态与姊妹项目

- **[KShunt](https://github.com/Afefegeb/KShunt)** — 共享 ARM64 GKI 2.0 内核钩子底座（以 `core/` 子模块集成并自动随发行版单包分发），提供全局 32 槽 BTI 安全 Veneer 池、4 槽优先级 RCU VFS 链复用、纯内核 `isolatedProcess` 归属服务与串行化版本优选加载器。
- **[fgetpriority](https://github.com/Afefegeb/fgetpriority)** — 姊妹内核模块，专注 `getpriority` / `setpriority` / `ioprio_get` / `ioprio_set` 与 `/sys/fs/cgroup/uid_<n>` 的按调用者 UID 可见性过滤，内置原生零轮询 **HMA-OSS** 自动同步。
  - 无论单装还是双装，`FuseVeil` 与 `fgetpriority` 行为完全一致；双装时在运行期共享同一份 `kshunt.ko`，零钩子冲突、零重复 Patch、支持任意顺序独立热重载/卸载，并可与 **HMA-OSS** 无缝组合使用。

## 开源许可与致谢

- **内核模块（`kernel/`）与 KShunt 底座（`core/`）**：采用 **GPL-2.0-only** 许可协议（详见 [LICENSE](LICENSE)）。
- **共享协议头（`include/fuseveil_uapi.h`）**：采用 **GPL-2.0-only OR Apache-2.0** 双许可。
- **用户态工具与 WebUI（`tools/`、`module/webroot/`）**：采用 **Apache-2.0** 许可协议（详见 [THIRD_PARTY_LICENSES/APACHE-2.0.txt](THIRD_PARTY_LICENSES/APACHE-2.0.txt)）。
- **原作者署名与致谢**：WebUI 界面结构、Miuix / Material 3 双主题风格、路径隐藏配置模型及探测工作流参考并改编自 [`XiaoTong6666/FuseHide`](https://github.com/XiaoTong6666/FuseHide)（Copyright © 2026 XiaoTong6666，Apache License 2.0），详情见 [NOTICE](NOTICE)。
