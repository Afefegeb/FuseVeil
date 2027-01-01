# FuseVeil

[🇺🇸 English README](README.md)

**FuseVeil** 是面向 **Android 12+ 原厂 GKI（ARM64 Linux 5.10 – 6.18）** 的内核级 VFS/FUSE 存储可见性模块。

FuseVeil 在 Linux 内核 VFS 层按调用者 UID 实施 `/storage/emulated/<user>` 与外置卷 `/storage/XXXX-XXXX` 的路径可见性策略，并配套独立的轻量控制工具与 KernelSU / APatch 内置 WebUI。

## 核心特性

- **内核 VFS 层策略执行**：直接在路径解析、文件打开、目录枚举与目录变更链路上按调用者 UID 实施过滤，天然保持多 UID 视图隔离。
- **ARM64 单指令热补丁**：采用 4 字节原子 `B/BL` 调用点替换；当模块距内核 `.text` 超过 `±128MB` 时，自动启用多槽位 **Tier-2 核心 `.text` 链接对齐尾隙跳板（`raw-veneer`）**（纯指令 `bti c; movz/movk×3 x16; br x16`，BTI + XOM 兼容、零 `/proc/vmallocinfo` 孤儿 RX 页），并支持 `synchronize_rcu_tasks()` 安全热卸载。
- **灵活的路径可见性策略**：
  - 支持主存储 `/storage/emulated/<user>` 与外置卷 `/storage/XXXX-XXXX` 的一级目录及嵌套相对路径（如 `Download/private`，父目录保持可见）
  - 支持全局规则与应用专属规则（兼容工作资料/应用分身跨用户 `appId` 匹配）
  - 支持主存储与外置存储独立配置的全隐藏模式与可见豁免列表
  - 支持 **Unicode 12.1 `Default_Ignorable_Code_Point`** 规范化与 ASCII 大小写折叠匹配
  - 内置 **`Android/data` 与 `Android/obb` Unicode 可忽略字符防护**
  - 支持目录/文件变更操作（`mkdir`/`mknod`/`open(O_CREAT|O_EXCL|O_TRUNC)`/`unlink`/`rmdir`/`rename`）的一致性错误语义处理
- **Root 专用控制通道**：原子 RCU 切换不可变二进制策略快照，支持回读当前生效快照，不创建 `/proc`、`/sys` 或 `/dev` 节点。
- **KernelSU / APatch 内置 WebUI**：四页式交互（**首页 / 配置 / 探测 / 设置**）、Miuix 与 Material 3 双视觉风格、**草稿 vs 内核已应用快照 Diff**，以及支持切换任意目标 UID 实测系统调用的 **Probe 工具**。
- **专注边界**：仅处理共享存储可见性，不涉及 `/proc/maps`、挂载表、`uname`、`SELinux` 或 `/system`。

## 支持的 GKI KMI（8 路 DDK CI）

`android12-5.10` · `android13-5.10` · `android13-5.15` · `android14-5.15` · `android14-6.1` · `android15-6.6` · `android16-6.12` · `android17-6.18`

## 本地验证与构建

```bash
# 运行宿主机单测、ARM64 跳板反汇编验证与 freestanding ARM64 fvctl 交叉编译
bash tests/run_tests.sh

# 使用 Docker DDK 编译指定 KMI 的 fuseveil.ko
bash kernel/build_ddk.sh android13-5.15
```

## 姊妹项目

- **[fgetpriority](https://github.com/Afefegeb/fgetpriority)** — 同架构的内核级 UID 优先级可见性模块（支持 GKI `5.10 – 6.18` 与实验性非 GKI `.kpm`），覆盖 `getpriority` / `setpriority` / `ioprio_get` / `ioprio_set`，内置 `isolatedProcess`（`90000..99999`）与 `SDK Sandbox`（`20000..29999`）宿主归属以及原生零轮询 **HMA-OSS** 自动同步。
  - `FuseVeil` 专注 **共享存储 VFS/FUSE 可见性**，`fgetpriority` 专注 **UID 优先级系统调用**，二者控制通道、Hook 点与 Tier-2 `raw-veneer` 跳板槽位完全正交，可与 **HMA-OSS** 无冲突共存组合使用。

## 开源许可与致谢

- **内核模块（`kernel/`）**：采用 **GPL-2.0-only** 许可协议（详见 [LICENSE](LICENSE)）。
- **共享协议头（`include/fuseveil_uapi.h`）**：采用 **GPL-2.0-only OR Apache-2.0** 双许可。
- **用户态工具与 WebUI（`tools/`、`module/webroot/`）**：采用 **Apache-2.0** 许可协议（详见 [THIRD_PARTY_LICENSES/APACHE-2.0.txt](THIRD_PARTY_LICENSES/APACHE-2.0.txt)）。
- **原作者署名与致谢**：WebUI 界面结构、Miuix / Material 3 双主题风格、路径隐藏配置模型及探测工作流参考并改编自 [`XiaoTong6666/FuseHide`](https://github.com/XiaoTong6666/FuseHide)（Copyright © 2026 XiaoTong6666，Apache License 2.0），详情见 [NOTICE](NOTICE)。
