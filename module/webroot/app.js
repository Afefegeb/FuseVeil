/*
 * SPDX-License-Identifier: Apache-2.0
 * FuseVeil WebUI Controller (ES Module)
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 * Four-tab workflow (Home / Config / Probe / Settings), draft-vs-applied
 * snapshot diff, and probe tools adapted from XiaoTong6666/FuseHide (Apache-2.0).
 * KernelSU WebUI pm/icon/toast/ripple integration adapted from KOWX712/ksu-webui-demo.
 */

import { exec, fullScreen, enableEdgeToEdge, toast as ksuToast, pm, listPackages, getPackagesInfo } from './assets/kernelsu.js';

const MODDIR = '/data/adb/modules/fuseveil';
const SYNC_SH = `${MODDIR}/scripts/sync.sh`;
const FVCTL = `${MODDIR}/bin/fvctl`;
const CFG_FILE = '/data/adb/fuseveil/config.ini';

/* Storage core packages excluded from rules to prevent FUSE self-deadlock */
const PROTECTED_STORAGE_PKGS = new Set([
  'com.android.providers.media.module',
  'com.google.android.providers.media.module',
  'com.android.providers.media',
  'com.android.externalstorage',
  'com.android.mtp',
]);

const HOOK_NAMES = [
  { bit: 1 << 0, name: 'iterate_dir' },
  { bit: 1 << 8, name: 'user_path_at' },
  { bit: 1 << 1, name: 'filename_lookup' },
  { bit: 1 << 10, name: 'do_sys_open' },
  { bit: 1 << 9, name: 'do_sys_openat2' },
  { bit: 1 << 2, name: 'do_filp_open' },
  { bit: 1 << 3, name: 'do_mkdirat' },
  { bit: 1 << 4, name: 'do_mknodat' },
  { bit: 1 << 5, name: 'do_unlinkat' },
  { bit: 1 << 6, name: 'do_rmdir' },
  { bit: 1 << 7, name: 'do_renameat2' },
  { bit: 1 << 11, name: 'vfs_getattr' },
];

const I18N = {
  zh: {
    subtitle: '内核级 FUSE 存储可见性引擎',
    demo_banner: '当前处于浏览器预览模式（未检测到 KernelSU/APatch WebUI 接口），使用模拟数据展示界面。',
    state_checking: '检测中...',
    home_working: '内核引擎运行中',
    home_disabled: '已暂停拦截',
    home_not_loaded: '内核模块未加载',
    home_kernel_engine: '内核引擎',
    home_config_sync: '配置同步与内核快照',
    home_hit_stats: '实时内核拦截统计',
    home_kernel_version: '内核版本',
    home_device_model: '设备型号',
    home_system: '系统版本',
    home_capabilities: '内核挂钩与存储环境',
    btn_apply_now: '立即应用',
    btn_reload_ko: '重载内核模块',
    btn_save_apply: '保存并应用',
    btn_restore_defaults: '恢复默认配置',
    btn_refresh_applied: '刷新内核快照',
    btn_compare_root: '对比 Root/UID',
    btn_reset_path: '重置路径',
    btn_clear_output: '清空输出',
    btn_copy_output: '复制输出',
    sync_ok: '已同步',
    sync_diff: '待应用',
    sync_unavail: '未连接',
    global_hide_config_title: '全局隐藏配置',
    search_apps_ph: '搜索应用名、包名或 UID...',
    filter_all: '全部',
    filter_configured: '已配置',
    filter_user: '用户应用',
    filter_system: '系统应用',
    loading_apps: '正在加载应用列表...',
    global_draft_banner: '编辑完成后点击右上角「保存并应用」，规则将原子写入 fuseveil.ko 并立即生效（无需重启）。',
    field_hide_all_root: '隐藏主存储所有一级目录',
    field_hide_all_root_desc: '仅对已勾选「继承全局规则」的应用生效：除豁免项外隐藏 /storage/emulated/0 下所有一级条目，未配置应用不受影响',
    field_hide_all_public: '隐藏外置存储所有一级目录',
    field_hide_all_public_desc: '仅对已勾选「继承全局规则」的应用生效：除豁免项外隐藏 /storage/XXXX-XXXX 公用卷一级条目',
    field_unicode_guard: 'Android/data & obb Unicode 防护',
    field_unicode_guard_desc: '拦截在 Android/data、Android/obb 路径中插入零宽/可忽略码点（如 ZWJ/ZWSP）的绕过探测',
    field_mutation_guard: '变更侧信道防护 (mkdir/create/rename)',
    field_mutation_guard_desc: '阻止通过 mkdir/mknod/O_CREAT 探测 EEXIST 或误删/覆盖隐藏目录',
    field_casefold: '大小写不敏感匹配 (Casefold)',
    field_casefold_desc: '对齐 Android FUSE/ext4/f2fs 大小写折叠行为（推荐开启）',
    field_strip_ign: '匹配前剥离 Unicode 可忽略字符',
    field_strip_ign_desc: '对齐内核 Unicode 12.1 Default_Ignorable_Code_Point 规范化规则',
    field_timing_mask: 'FUSE 耗时对齐（防反向耗时侧信道）',
    field_timing_mask_desc: '拦截隐藏路径返回 ENOENT 前，对同卷确定性随机假名发起一次只读查询以对齐真实 FUSE 延迟',
    field_global_targets: '全局隐藏目标（每行一项）',
    field_global_targets_help: '支持一级名称（如 su、MT2）及嵌套相对路径（如 Download/private），父目录保持可见。',
    field_global_packages: '继承全局规则的应用包名（每行一项）',
    field_global_packages_help: '这些应用的 UID 将自动应用上方的全局隐藏目标与全隐藏设置。',
    field_exempt_root: '主存储全隐藏可见豁免项',
    field_exempt_public: '外置存储全隐藏可见豁免项',
    app_inherit_global: '继承全局隐藏规则',
    app_inherit_global_desc: '开启后该应用同时生效全局隐藏目标与全局全隐藏策略',
    app_specific_targets: '应用专属隐藏目标（每行一项）',
    app_specific_targets_help: '仅对该应用生效的一级目录或嵌套相对路径（例如 MT2、xinhao、Download/private）。留空则不设专属规则。',
    probe_target_section: '探测身份与目标路径',
    probe_uid_label: '模拟调用者 UID（内核真实视图验证）',
    probe_uid_help: 'fvctl 将切换到目标 UID 执行真实 Linux 系统调用，直接验证该 App 看到的内核视图（无需安装测试 APK）。',
    label_primary_path: '主路径',
    label_secondary_path: '第二路径（用于 Rename / Move）',
    section_common_probes: '常用探测',
    section_mutation_probes: '变更探测（侧信道验证）',
    section_utilities: '辅助工具',
    section_probe_output: '探测输出',
    probe_output_empty: '点击上方任意探测按钮以执行真实内核系统调用测试。',
    settings_group_appearance: '外观与语言',
    settings_group_runtime: '内核运行时',
    settings_ui_style: '界面风格',
    settings_ui_style_desc: '在 Material 3 (Monet 动态取色) 与 Miuix 之间切换',
    settings_theme: '颜色主题',
    settings_theme_desc: '跟随系统、浅色或深色',
    theme_system: '自动',
    theme_light: '浅色',
    theme_dark: '深色',
    settings_lang: '语言 / Language',
    settings_reset_stats: '清零内核拦截计数',
    settings_reset_stats_desc: '重置 Lookup / Open / Readdir / Mutation / Unicode 计数器',
    settings_clear_policy: '清空当前内核策略',
    settings_clear_policy_desc: '仅清空内存中的规则（不删除磁盘配置文件），重新应用即可恢复',
    settings_about: '关于与开源许可',
    about_tagline: '面向 Android 12+ GKI 的内核级 VFS/FUSE 存储可见性引擎',
    license_kernel_title: '内核模块 (kernel/fuseveil.ko)',
    license_kernel_desc: '基于 GNU General Public License v2.0 only 开源发布',
    license_userspace_title: '控制工具与 WebUI',
    license_userspace_desc: 'freestanding fvctl 与内置 WebUI，遵循 Apache License 2.0',
    credit_fusehide_desc: '四页交互结构、配置规则模型与探测工作流参考与改编（Copyright © 2026 XiaoTong6666）',
    credit_webui_desc: 'KernelSU WebUI 桥接、Monet 取色、安全区、返回历史栈与动效参考自 ksu-webui-demo 与 Rouyashiki/YukiZygisk',
    modal_applied_title: '已应用内核快照 & 差异对比',
    nav_home: '首页',
    nav_config: '配置',
    nav_probe: '探测',
    nav_settings: '设置',
    toast_applied: '规则已原子应用到内核',
    toast_reloaded: '内核模块已重载',
    toast_copied: '已复制到剪贴板',
    toast_cleared: '已清空内核内存策略',
    toast_stats_reset: '拦截计数已清零',
  },
  en: {
    subtitle: 'Kernel-level FUSE Storage Visibility Engine',
    demo_banner: 'Browser preview mode (KernelSU/APatch WebUI bridge not detected). Showing simulated state.',
    state_checking: 'Checking...',
    home_working: 'Kernel Engine Active',
    home_disabled: 'Filtering Paused',
    home_not_loaded: 'Kernel Module Not Loaded',
    home_kernel_engine: 'Kernel Engine',
    home_config_sync: 'Config Sync & Kernel Snapshot',
    home_hit_stats: 'Live Interception Counters',
    home_kernel_version: 'Kernel',
    home_device_model: 'Device',
    home_system: 'System',
    home_capabilities: 'Hook Coverage & Storage Environment',
    btn_apply_now: 'Apply Now',
    btn_reload_ko: 'Reload Module',
    btn_save_apply: 'Save & Apply',
    btn_restore_defaults: 'Restore Defaults',
    btn_refresh_applied: 'Refresh Snapshot',
    btn_compare_root: 'Root vs UID',
    btn_reset_path: 'Reset Path',
    btn_clear_output: 'Clear',
    btn_copy_output: 'Copy',
    sync_ok: 'Synced',
    sync_diff: 'Needs Apply',
    sync_unavail: 'Offline',
    global_hide_config_title: 'Global Hide Configuration',
    search_apps_ph: 'Search app name, package or UID...',
    filter_all: 'All',
    filter_configured: 'Configured',
    filter_user: 'User Apps',
    filter_system: 'System',
    loading_apps: 'Loading installed packages...',
    global_draft_banner: 'Tap "Save & Apply" to compile and atomically swap rules into fuseveil.ko with zero reboot.',
    field_hide_all_root: 'Hide All Primary Root Entries',
    field_hide_all_root_desc: 'Applies only to apps inheriting global rules: hides all 1st-level entries under /storage/emulated/0 except exemptions (unconfigured apps are unaffected)',
    field_hide_all_public: 'Hide All Public Volume Root Entries',
    field_hide_all_public_desc: 'Applies only to apps inheriting global rules: hides all 1st-level entries under /storage/XXXX-XXXX except public exemptions',
    field_unicode_guard: 'Android/data & obb Unicode Guard',
    field_unicode_guard_desc: 'Block Default_Ignorable (ZWJ/ZWSP) spoofing inside Android/data and Android/obb paths',
    field_mutation_guard: 'Mutation Side-Channel Guard',
    field_mutation_guard_desc: 'Prevent EEXIST/EISDIR leaks and accidental deletion via mkdir/mknod/O_CREAT/rename',
    field_casefold: 'ASCII Case-Insensitive Match',
    field_casefold_desc: 'Match Android FUSE/ext4/f2fs casefold behavior (recommended)',
    field_strip_ign: 'Strip Unicode Ignorables Before Match',
    field_strip_ign_desc: 'Canonicalize paths using Unicode 12.1 Default_Ignorable_Code_Point rules',
    field_timing_mask: 'FUSE Timing Mask (Shadow Lookup)',
    field_timing_mask_desc: 'Perform a read-only shadow lookup on a per-boot deterministic nonexistent sibling before returning ENOENT',
    field_global_targets: 'Global Hidden Targets (one per line)',
    field_global_targets_help: 'First-level names (su, MT2) or nested relative paths (Download/private).',
    field_global_packages: 'Packages Inheriting Global Rules (one per line)',
    field_global_packages_help: 'UIDs of these packages inherit the global hidden targets and hide-all toggles.',
    field_exempt_root: 'Primary Visible Exemptions',
    field_exempt_public: 'Public Volume Visible Exemptions',
    app_inherit_global: 'Inherit Global Rules',
    app_inherit_global_desc: 'Apply global hidden targets and hide-all toggles to this package',
    app_specific_targets: 'App-Specific Hidden Targets (one per line)',
    app_specific_targets_help: 'First-level entries or nested relative paths hidden only for this app.',
    probe_target_section: 'Probe Identity & Target Paths',
    probe_uid_label: 'Simulated Caller UID (Real Kernel View)',
    probe_uid_help: 'fvctl drops to the selected UID and executes real Linux syscalls directly against the kernel.',
    label_primary_path: 'Primary Path',
    label_secondary_path: 'Secondary Path (for Rename / Move)',
    section_common_probes: 'Common Probes',
    section_mutation_probes: 'Mutation Probes (Side-Channel Checks)',
    section_utilities: 'Utilities',
    section_probe_output: 'Probe Output',
    probe_output_empty: 'Tap any probe button above to execute a real kernel syscall test.',
    settings_group_appearance: 'Appearance & Language',
    settings_group_runtime: 'Kernel Runtime',
    settings_ui_style: 'UI Style',
    settings_ui_style_desc: 'Switch between Material 3 (Monet dynamic colors) and Miuix',
    settings_theme: 'Theme',
    settings_theme_desc: 'Follow system, light, or dark',
    theme_system: 'Auto',
    theme_light: 'Light',
    theme_dark: 'Dark',
    settings_lang: 'Language / 语言',
    settings_reset_stats: 'Reset Kernel Hit Counters',
    settings_reset_stats_desc: 'Zero lookup/open/readdir/mutation/unicode counters',
    settings_clear_policy: 'Clear Active Kernel Policy',
    settings_clear_policy_desc: 'Clears in-memory kernel policy without deleting saved config.ini',
    settings_about: 'About & Open-Source Licenses',
    about_tagline: 'Kernel-level VFS/FUSE storage visibility engine for Android 12+ GKI',
    license_kernel_title: 'Kernel Module (kernel/fuseveil.ko)',
    license_kernel_desc: 'Licensed under GNU General Public License v2.0 only',
    license_userspace_title: 'CLI Tool & Built-in WebUI',
    license_userspace_desc: 'Freestanding fvctl and WebUI licensed under Apache License 2.0',
    credit_fusehide_desc: 'Four-tab workflow, hide policy model, and probe flow adapted from XiaoTong6666/FuseHide (Copyright © 2026 XiaoTong6666)',
    credit_webui_desc: 'KernelSU WebUI bridge, Monet theming, insets, history navigation, and motion inspired by ksu-webui-demo and Rouyashiki/YukiZygisk',
    modal_applied_title: 'Applied Kernel Snapshot & Diff',
    nav_home: 'Home',
    nav_config: 'Config',
    nav_probe: 'Probe',
    nav_settings: 'Settings',
    toast_applied: 'Policy atomically applied to kernel',
    toast_reloaded: 'Kernel module reloaded',
    toast_copied: 'Copied to clipboard',
    toast_cleared: 'Kernel memory policy cleared',
    toast_stats_reset: 'Interception counters reset',
  },
};

const state = {
  lang: localStorage.getItem('fv_lang') || 'zh',
  uiStyle: localStorage.getItem('fv_ui_style') || 'material',
  theme: localStorage.getItem('fv_theme') || 'system',
  isDemo: false,
  activeTab: 'home',
  subpage: null,
  detailPkg: null,
  modalOpen: false,
  scrollPositions: {},
  appFilter: 'all',
  appQuery: '',
  status: null,
  env: null,
  applied: null,
  apps: [],
  draft: defaultConfig(),
};

let isScrolling = false;
let scrollTimer = null;
let iconObserver = null;
let toastTimer = null;

function defaultConfig() {
  return {
    enabled: true,
    hide_all_root: false,
    hide_all_public: false,
    unicode_android_guard: true,
    casefold_match: true,
    strip_ignorables: true,
    mutation_guard: true,
    timing_mask: true,
    exempt_root: ['Android', 'DCIM', 'Document', 'Download', 'Movies', 'Pictures'],
    exempt_public: ['Android', 'DCIM', 'Document', 'Download', 'Movies', 'Pictures'],
    global_targets: ['su', 'daemonsu'],
    global_packages: ['com.eltavine.duckdetector'],
    pkg_rules: { 'com.eltavine.duckdetector': ['MT2', 'xinhao'] },
  };
}

function t(key) {
  return (I18N[state.lang] && I18N[state.lang][key]) || I18N.zh[key] || key;
}

function hasKsuBridge() {
  return typeof globalThis.ksu === 'object' && typeof globalThis.ksu.exec === 'function';
}

function showToast(msg) {
  if (hasKsuBridge() && typeof globalThis.ksu.toast === 'function') {
    ksuToast(msg);
    return;
  }
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}

/* ==================== MD3 Scroll-Aware Ripple Engine ==================== */
function bindRipples(root = document) {
  root.querySelectorAll('.ripple-element').forEach((el) => {
    if (el.dataset.rippleBound === '1') return;
    el.dataset.rippleBound = '1';

    el.addEventListener('pointerdown', (ev) => {
      const rect = el.getBoundingClientRect();
      const size = Math.max(rect.width, rect.height);
      const x = ev.clientX - rect.left - size / 2;
      const y = ev.clientY - rect.top - size / 2;
      const duration = Math.min(0.65, Math.max(0.24, 0.22 + (rect.width / 900) * 0.35));

      const ripple = document.createElement('span');
      ripple.className = 'ripple';
      ripple.style.width = `${size}px`;
      ripple.style.height = `${size}px`;
      ripple.style.left = `${x}px`;
      ripple.style.top = `${y}px`;
      ripple.style.animationDuration = `${duration}s`;
      ripple.style.transition = `opacity ${duration}s ease`;

      const bg = getComputedStyle(el).backgroundColor || '';
      const m = bg.match(/\d+/g);
      if (m && m.length >= 3) {
        const luma = Number(m[0]) * 0.299 + Number(m[1]) * 0.587 + Number(m[2]) * 0.114;
        if (luma < 110) ripple.style.backgroundColor = 'rgba(255, 255, 255, 0.24)';
      }

      let removed = false;
      const finish = () => {
        if (removed) return;
        removed = true;
        ripple.classList.add('end');
        setTimeout(() => ripple.remove(), duration * 1000);
      };

      const upHandler = () => setTimeout(finish, 70);
      el.addEventListener('pointerup', upHandler, { once: true });
      el.addEventListener('pointercancel', upHandler, { once: true });
      el.addEventListener('pointerleave', upHandler, { once: true });

      setTimeout(() => {
        if (!isScrolling && !removed) el.appendChild(ripple);
      }, 45);
    });
  });
}

/* ==================== Exec & PackageManager Helpers ==================== */
function shQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

async function runCmd(cmd) {
  if (!hasKsuBridge()) {
    state.isDemo = true;
    return demoExec(cmd);
  }
  const res = await exec(cmd);
  return {
    errno: Number(res.errno) || 0,
    stdout: String(res.stdout || ''),
    stderr: String(res.stderr || ''),
  };
}

function demoExec(cmd) {
  if (cmd.includes('fvctl') && cmd.includes(' status')) {
    return {
      errno: 0,
      stdout: JSON.stringify({
        loaded: true,
        proto: 1,
        backend: 'raw-veneer',
        hook_mask: 0xfff,
        enabled: state.draft.enabled,
        flags: 121,
        generation: 3,
        rule_count: Object.keys(state.draft.pkg_rules).length + state.draft.global_packages.length,
        entry_count: state.draft.global_targets.length + 14,
        patched_callsites: 14,
        veneer_slots: 8,
        blob_size: 468,
        hits: { lookup: 19, open: 4, readdir: 27, mutation: 3, unicode_guard: 2 },
      }),
      stderr: '',
    };
  }
  if (cmd.includes('fvctl') && cmd.includes(' dump')) {
    return {
      errno: 0,
      stdout: JSON.stringify({
        ok: true,
        generation: 3,
        flags: 121,
        enabled: state.draft.enabled,
        hide_all_root: state.draft.hide_all_root,
        hide_all_public: state.draft.hide_all_public,
        unicode_android_guard: state.draft.unicode_android_guard,
        mutation_guard: state.draft.mutation_guard,
        timing_mask: state.draft.timing_mask,
        global_targets: state.draft.global_targets.map((s) => s.toLowerCase()),
        root_exemptions: state.draft.exempt_root.map((s) => s.toLowerCase()),
        public_exemptions: state.draft.exempt_public.map((s) => s.toLowerCase()),
        rules: [{ uid: 10234, flags: 3, inherit_global: true, targets: ['mt2', 'xinhao'] }],
      }),
      stderr: '',
    };
  }
  if (cmd.includes('env-info')) {
    return {
      errno: 0,
      stdout: JSON.stringify({
        version: 'v0.1.0',
        versionCode: '1',
        kernel: '5.15.167-android13-8-gki (Demo)',
        device: 'Android Device',
        android: 'Android 15 (API 35)',
        fuse_bpf: 'false',
        vold_isolation: 'true',
        sdcardfs: 'false',
      }),
      stderr: '',
    };
  }
  if (cmd.includes('list-apps')) {
    return {
      errno: 0,
      stdout: [
        'com.eltavine.duckdetector|10234|0',
        'com.example.fileprobe|10288|0',
        'com.tencent.mm|10190|0',
        'com.android.providers.media.module|10052|1',
      ].join('\n'),
      stderr: '',
    };
  }
  if (cmd.includes('get-config')) {
    return { errno: 0, stdout: serializeConfigIni(state.draft), stderr: '' };
  }
  if (cmd.includes(' probe ')) {
    const m = cmd.match(/probe (\w+) (\d+) '([^']*)'/);
    const op = m ? m[1] : 'stat';
    const uid = m ? Number(m[2]) : 0;
    const p = m ? m[3] : '/storage/emulated/0/MT2';
    const hidden = uid === 10234 && /mt2|xinhao|su|daemonsu/i.test(p.replace(/[\u200b-\u200f\u2060\ufeff]/g, ''));
    if (hidden) {
      const err = op === 'mkdir' ? '13 (EACCES)' : op === 'create' ? '1 (EPERM)' : '2 (ENOENT)';
      return { errno: 0, stdout: `[uid=${uid}] ${op} ${p}\nRESULT: FAIL errno=${err}\n`, stderr: '' };
    }
    return { errno: 0, stdout: `[uid=${uid}] ${op} ${p}\nRESULT: OK (demo visible)\n`, stderr: '' };
  }
  return { errno: 0, stdout: '{"ok":true}', stderr: '' };
}

async function loadInstalledApps() {
  // 1. Prefer modern KernelSU WebUI Package Manager API (real labels, versions, isSystem, icons)
  if (hasKsuBridge()) {
    try {
      let pkgNames = [];
      let infos = [];
      if (pm.support) {
        pkgNames = pm.listPackages('all') || [];
        if (pkgNames.length > 0) infos = pm.getPackagesInfo(pkgNames) || [];
      } else if (typeof globalThis.ksu?.getPackagesInfo === 'function') {
        pkgNames = await listPackages('all');
        if (pkgNames.length > 0) infos = await getPackagesInfo(pkgNames);
      }

      if (Array.isArray(infos) && infos.length > 0) {
        const mapped = infos
          .filter((p) => p && p.packageName && !p.error)
          .map((p) => ({
            pkg: p.packageName,
            label: p.appLabel || p.packageName,
            uid: typeof p.uid === 'number' ? p.uid : 0,
            isSys: Boolean(p.isSystem),
            version: p.versionName ? `${p.versionName} (${p.versionCode ?? ''})` : '',
            hasKsuIcon: true,
          }));
        if (mapped.length > 0) return mapped;
      }
    } catch {
      // Fallback cleanly to shell packages.list
    }
  }

  // 2. Fallback: sync.sh list-apps (also powers browser demo)
  const res = await runCmd(`sh ${SYNC_SH} list-apps`);
  if (res.errno !== 0 || !res.stdout.trim()) return [];
  return res.stdout
    .trim()
    .split(/\r?\n/)
    .map((line) => {
      const [pkg, uid, sys] = line.split('|');
      return {
        pkg,
        label: pkg,
        uid: Number(uid) || 0,
        isSys: sys === '1',
        version: '',
        hasKsuIcon: hasKsuBridge(),
      };
    })
    .filter((a) => a.pkg);
}

/* ==================== Config INI Parser / Serializer ==================== */
function parseLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !s.startsWith('#') && !s.startsWith(';'));
}

function parseConfigIni(iniText) {
  const cfg = {
    enabled: true,
    hide_all_root: false,
    hide_all_public: false,
    unicode_android_guard: true,
    casefold_match: true,
    strip_ignorables: true,
    mutation_guard: true,
    timing_mask: true,
    exempt_root: [],
    exempt_public: [],
    global_targets: [],
    global_packages: [],
    pkg_rules: {},
  };
  let sec = 'top';
  let curPkg = null;

  for (const rawLine of String(iniText || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      const name = line.slice(1, -1).trim();
      curPkg = null;
      if (name.startsWith('pkg:')) {
        sec = 'pkg';
        curPkg = name.slice(4).trim();
        if (curPkg && !cfg.pkg_rules[curPkg]) cfg.pkg_rules[curPkg] = [];
      } else {
        sec = name;
      }
      continue;
    }
    if (sec === 'top') {
      const idx = line.indexOf('=');
      if (idx < 0) continue;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      const b = v === '1' || v.toLowerCase() === 'true';
      if (k in cfg && typeof cfg[k] === 'boolean') cfg[k] = b;
    } else if (sec === 'exempt_root') {
      cfg.exempt_root.push(line);
    } else if (sec === 'exempt_public') {
      cfg.exempt_public.push(line);
    } else if (sec === 'global_targets') {
      cfg.global_targets.push(line);
    } else if (sec === 'global_packages') {
      cfg.global_packages.push(line);
    } else if (sec === 'pkg' && curPkg) {
      cfg.pkg_rules[curPkg].push(line);
    }
  }
  return cfg;
}

function serializeConfigIni(cfg) {
  const out = [
    '# FuseVeil Configuration',
    `enabled=${cfg.enabled ? 1 : 0}`,
    `hide_all_root=${cfg.hide_all_root ? 1 : 0}`,
    `hide_all_public=${cfg.hide_all_public ? 1 : 0}`,
    `unicode_android_guard=${cfg.unicode_android_guard ? 1 : 0}`,
    `casefold_match=${cfg.casefold_match ? 1 : 0}`,
    `strip_ignorables=${cfg.strip_ignorables ? 1 : 0}`,
    `mutation_guard=${cfg.mutation_guard ? 1 : 0}`,
    `timing_mask=${cfg.timing_mask ? 1 : 0}`,
    '',
    '[exempt_root]',
    ...cfg.exempt_root,
    '',
    '[exempt_public]',
    ...cfg.exempt_public,
    '',
    '[global_targets]',
    ...cfg.global_targets,
    '',
    '[global_packages]',
    ...cfg.global_packages,
  ];
  for (const [pkg, targets] of Object.entries(cfg.pkg_rules)) {
    if (!targets || targets.length === 0) continue;
    out.push('', `[pkg:${pkg}]`, ...targets);
  }
  return out.join('\n') + '\n';
}

/* ==================== History-Backed Navigation & M3E Motion ==================== */
const MOTION_EASING = 'cubic-bezier(0.2, 0.8, 0.2, 1)';
const reducedMotionQuery = typeof matchMedia === 'function'
  ? matchMedia('(prefers-reduced-motion: reduce)')
  : null;

function animateSurface(el, transition = 'tab') {
  if (!el || typeof el.animate !== 'function' || reducedMotionQuery?.matches) return;
  const fromTransform =
    transition === 'push'
      ? 'translateX(20px)'
      : transition === 'pop'
        ? 'translateX(-14px)'
        : 'translateY(10px)';
  for (const anim of el.getAnimations()) anim.cancel();
  el.animate(
    [
      { opacity: 0, transform: fromTransform },
      { opacity: 1, transform: 'none' },
    ],
    {
      duration: transition === 'pop' ? 180 : 220,
      easing: MOTION_EASING,
    }
  );
}

function buildNavState(tab, sub = null, pkg = null, modal = false) {
  return { fvNav: true, fvTab: tab, fvSub: sub, fvPkg: pkg, fvModal: modal };
}

function buildNavUrl(tab, sub = null) {
  const url = new URL(location.href);
  url.searchParams.set('tab', tab);
  if (sub) url.searchParams.set('view', sub);
  else url.searchParams.delete('view');
  return url;
}

function initHistory() {
  try {
    if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
    const cur = history.state;
    if (cur && cur.fvNav) {
      state.activeTab = cur.fvTab || 'home';
      state.subpage = cur.fvSub || null;
      state.detailPkg = cur.fvPkg || null;
      state.modalOpen = Boolean(cur.fvModal);
      return;
    }
    const params = new URLSearchParams(location.search);
    const reqTab = ['home', 'config', 'probe', 'settings'].includes(params.get('tab'))
      ? params.get('tab')
      : 'home';
    history.replaceState(buildNavState('home'), '', buildNavUrl('home'));
    if (reqTab !== 'home') {
      state.activeTab = reqTab;
      history.pushState(buildNavState(reqTab), '', buildNavUrl(reqTab));
    }
  } catch {
    // Some embedded file:// WebViews restrict replaceState with query URLs; fall back cleanly.
    try {
      history.replaceState(buildNavState('home'), '');
    } catch {}
  }
}

function pushNavHistory(nextState) {
  try {
    history.pushState(nextState, '', buildNavUrl(nextState.fvTab, nextState.fvSub));
  } catch {
    try {
      history.pushState(nextState, '');
    } catch {}
  }
}

function replaceNavHistory(nextState) {
  try {
    history.replaceState(nextState, '', buildNavUrl(nextState.fvTab, nextState.fvSub));
  } catch {
    try {
      history.replaceState(nextState, '');
    } catch {}
  }
}

function saveCurrentScroll() {
  if (!state.subpage) {
    state.scrollPositions[state.activeTab] = window.scrollY || 0;
  }
}

function navigateTab(tab) {
  if (state.modalOpen) {
    closeDiffModal();
    return;
  }
  if (state.activeTab === tab && !state.subpage) return;
  saveCurrentScroll();

  if (tab === 'home') {
    if (history.state?.fvNav && (history.state.fvTab !== 'home' || history.state.fvSub)) {
      // Do NOT pre-mutate state before history.back(); let popstate drive the transition cleanly.
      history.back();
      return;
    }
    state.activeTab = 'home';
    state.subpage = null;
    state.detailPkg = null;
    replaceNavHistory(buildNavState('home'));
    showPage('tab', { restoreScroll: true });
    return;
  }

  const wasHome = state.activeTab === 'home' && !state.subpage;
  state.activeTab = tab;
  state.subpage = null;
  state.detailPkg = null;

  if (wasHome) {
    pushNavHistory(buildNavState(tab));
  } else {
    replaceNavHistory(buildNavState(tab));
  }
  showPage('tab', { restoreScroll: true });
}

function openSubpage(sub, pkg = null) {
  saveCurrentScroll();
  state.subpage = sub;
  state.detailPkg = pkg;
  pushNavHistory(buildNavState(state.activeTab, sub, pkg, false));
  showPage('push', { restoreScroll: false });
}

function closeSubpage() {
  if (!state.subpage) return;
  if (history.state?.fvNav && history.state.fvSub) {
    history.back();
    return;
  }
  state.subpage = null;
  state.detailPkg = null;
  showPage('pop', { restoreScroll: true });
}

function handlePopState(ev) {
  const s = ev.state && ev.state.fvNav
    ? ev.state
    : buildNavState('home', null, null, false);

  // 1. Handle modal open/close transitions first
  if (state.modalOpen && !s.fvModal) {
    hideDiffModalElement();
  } else if (!state.modalOpen && s.fvModal) {
    showDiffModalElement();
  }

  // 2. Reconcile against BOTH state and active DOM page so view can never drift out of sync
  const prevSub = state.subpage;
  const nextTab = s.fvTab || 'home';
  const nextSub = s.fvSub || null;
  const nextPkg = s.fvPkg || null;
  const wantId = nextSub ? `page-${nextSub}` : `page-${nextTab}`;
  const activeDomId = document.querySelector('.page.active')?.id || '';

  if (prevSub !== nextSub || state.activeTab !== nextTab || state.detailPkg !== nextPkg || activeDomId !== wantId) {
    if (!prevSub && nextSub) saveCurrentScroll();
    state.activeTab = nextTab;
    state.subpage = nextSub;
    state.detailPkg = nextPkg;

    const transition = prevSub && !nextSub ? 'pop' : !prevSub && nextSub ? 'push' : 'tab';
    showPage(transition, { restoreScroll: !nextSub });
  }
}

function showPage(transition = 'tab', { restoreScroll = false } = {}) {
  document.querySelectorAll('.page').forEach((p) => {
    p.classList.remove('active');
  });

  const backBtn = document.getElementById('backBtn');
  const saveBtn = document.getElementById('saveSubpageBtn');
  const refreshBtn = document.getElementById('refreshBtn');
  const globalCfgBtn = document.getElementById('topGlobalConfigBtn');
  const nav = document.getElementById('bottomNav');
  const topTitle = document.getElementById('topTitle');

  let targetEl = null;
  if (state.subpage === 'global-config') {
    targetEl = document.getElementById('page-global-config');
    backBtn.classList.remove('hidden');
    saveBtn.classList.remove('hidden');
    refreshBtn.classList.add('hidden');
    globalCfgBtn.classList.add('hidden');
    nav.classList.add('nav-hidden');
    topTitle.textContent = t('global_hide_config_title');
    populateGlobalForm();
  } else if (state.subpage === 'app-detail' && state.detailPkg) {
    targetEl = document.getElementById('page-app-detail');
    backBtn.classList.remove('hidden');
    saveBtn.classList.remove('hidden');
    refreshBtn.classList.add('hidden');
    globalCfgBtn.classList.add('hidden');
    nav.classList.add('nav-hidden');
    const app = state.apps.find((a) => a.pkg === state.detailPkg);
    topTitle.textContent = app ? app.label : state.detailPkg;
    populateAppDetailForm(state.detailPkg);
  } else {
    targetEl = document.getElementById(`page-${state.activeTab}`);
    backBtn.classList.add('hidden');
    saveBtn.classList.add('hidden');
    refreshBtn.classList.toggle('hidden', state.activeTab !== 'home');
    globalCfgBtn.classList.toggle('hidden', state.activeTab !== 'config');
    nav.classList.remove('nav-hidden');

    const titleMap = {
      home: 'FuseVeil',
      config: t('nav_config'),
      probe: t('nav_probe'),
      settings: t('nav_settings'),
    };
    topTitle.textContent = titleMap[state.activeTab] || 'FuseVeil';

    document.querySelectorAll('.nav-item').forEach((btn) => {
      const on = btn.dataset.tab === state.activeTab;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
  }

  if (targetEl) {
    targetEl.classList.add('active');
    animateSurface(targetEl, transition);
  }

  const nextTop = restoreScroll ? (state.scrollPositions[state.activeTab] || 0) : 0;
  requestAnimationFrame(() => {
    window.scrollTo({ top: nextTop, behavior: 'instant' });
    document.getElementById('topbar').classList.toggle('scrolled', nextTop > 4);
  });
}

/* ==================== Rendering ==================== */
function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const k = el.getAttribute('data-i18n');
    if (k) el.textContent = t(k);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const k = el.getAttribute('data-i18n-placeholder');
    if (k) el.setAttribute('placeholder', t(k));
  });
}

function applyPreferences() {
  document.documentElement.setAttribute('data-ui-style', state.uiStyle);
  document.documentElement.setAttribute('data-theme', state.theme);
  document.querySelectorAll('#uiStyleControl button').forEach((b) =>
    b.classList.toggle('active', b.dataset.style === state.uiStyle)
  );
  document.querySelectorAll('#themeControl button').forEach((b) =>
    b.classList.toggle('active', b.dataset.themeVal === state.theme)
  );
  document.querySelectorAll('#langControl button').forEach((b) =>
    b.classList.toggle('active', b.dataset.lang === state.lang)
  );
  applyI18n();
}

function renderHome() {
  const st = state.status;
  const env = state.env;
  const hero = document.getElementById('heroCard');
  const badge = document.getElementById('backendBadge');
  const title = document.getElementById('heroTitle');
  const summary = document.getElementById('heroSummary');
  const toggle = document.getElementById('masterEnableToggle');

  hero.classList.remove('checking', 'healthy', 'error');
  if (!st || !st.loaded) {
    hero.classList.add('error');
    title.textContent = t('home_not_loaded');
    summary.textContent = 'fuseveil.ko not detected';
    badge.classList.add('hidden');
    toggle.checked = false;
  } else if (!st.enabled) {
    hero.classList.add('checking');
    title.textContent = t('home_disabled');
    summary.textContent = `${st.backend} · ${st.patched_callsites} callsites · Gen #${st.generation}`;
    badge.textContent = st.backend.toUpperCase();
    badge.className = 'status-tag neutral';
    toggle.checked = false;
  } else {
    hero.classList.add('healthy');
    title.textContent = t('home_working');
    summary.textContent = `${env ? env.version : 'v0.1.0'} · ${st.rule_count} rules · ${st.entry_count} entries`;
    badge.textContent = st.backend.toUpperCase();
    badge.className = 'status-tag primary';
    toggle.checked = true;
  }

  const mask = st && st.loaded ? st.hook_mask : 0;
  const activeCount = HOOK_NAMES.filter((h) => (mask & h.bit) !== 0).length;
  const ratioTag = document.getElementById('hookRatioTag');
  ratioTag.textContent = `${activeCount}/${HOOK_NAMES.length}`;
  ratioTag.className = activeCount >= 3 ? 'status-tag ok' : 'status-tag err';

  document.getElementById('engineDetail1').textContent =
    st && st.loaded ? `fuseveil.ko (${st.backend}, ${st.veneer_slots} veneers)` : 'fuseveil.ko (offline)';
  document.getElementById('engineDetail2').textContent =
    st && st.loaded ? `Patched callsites: ${st.patched_callsites} · Blob: ${st.blob_size} B` : '--';

  document.getElementById('genTag').textContent = `Gen #${st && st.loaded ? st.generation : 0}`;
  const hits = (st && st.hits) || {};
  document.getElementById('statLookup').textContent = hits.lookup ?? 0;
  document.getElementById('statOpen').textContent = hits.open ?? 0;
  document.getElementById('statReaddir').textContent = hits.readdir ?? 0;
  document.getElementById('statMutation').textContent = hits.mutation ?? 0;
  document.getElementById('statUnicode').textContent = hits.unicode_guard ?? 0;

  const diff = computeDraftVsAppliedDiff();
  const syncTag = document.getElementById('syncStatusTag');
  const syncSum = document.getElementById('syncSummaryText');
  if (!state.applied || !state.applied.ok) {
    syncTag.textContent = t('sync_unavail');
    syncTag.className = 'status-tag err';
    syncSum.textContent = 'No live kernel snapshot available';
  } else if (diff.hasDiff) {
    syncTag.textContent = t('sync_diff');
    syncTag.className = 'status-tag warn';
    syncSum.textContent = diff.summary;
  } else {
    syncTag.textContent = t('sync_ok');
    syncTag.className = 'status-tag ok';
    syncSum.textContent = `Gen #${state.applied.generation} · ${state.applied.rules.length} UID rules active`;
  }

  if (env) {
    const verTag = document.getElementById('aboutVersionTag');
    if (verTag && env.version) verTag.textContent = env.version;
    document.getElementById('infoKernel').textContent = env.kernel || '--';
    document.getElementById('infoDevice').textContent = env.device || '--';
    document.getElementById('infoAndroid').textContent = env.android || '--';
    document.getElementById('storageEnvList').innerHTML = [
      ['FUSE BPF', 'ro.fuse.bpf.is_running', env.fuse_bpf],
      ['Vold App Data Isolation', 'persist.sys.vold_app_data_isolation_enabled', env.vold_isolation],
      ['SDCardFS', 'external_storage.sdcardfs.enabled', env.sdcardfs],
    ]
      .map(([title, key, val]) => {
        const v = String(val ?? 'unknown');
        const cls = v === 'true' ? 'ok' : v === 'false' ? 'neutral' : 'warn';
        return (
          `<div class="kv-row">` +
            `<div class="kv-key-col">` +
              `<span class="kv-title">${escapeHtml(title)}</span>` +
              `<span class="kv-k">${escapeHtml(key)}</span>` +
            `</div>` +
            `<span class="status-tag ${cls} kv-v">${escapeHtml(v)}</span>` +
          `</div>`
        );
      })
      .join('');
  }

  document.getElementById('hookChips').innerHTML = HOOK_NAMES.map(
    (h) => `<span class="hook-chip ${(mask & h.bit) ? 'on' : ''}">${(mask & h.bit) ? '✓ ' : '✕ '}${h.name}</span>`
  ).join('');
}

function computeDraftVsAppliedDiff() {
  if (!state.applied || !state.applied.ok) return { hasDiff: true, summary: 'No snapshot' };
  const diffs = [];
  const a = state.applied;
  const d = state.draft;
  if (Boolean(a.enabled) !== Boolean(d.enabled)) diffs.push('enabled');
  if (Boolean(a.hide_all_root) !== Boolean(d.hide_all_root)) diffs.push('hide_all_root');
  if (Boolean(a.hide_all_public) !== Boolean(d.hide_all_public)) diffs.push('hide_all_public');
  if (Boolean(a.unicode_android_guard) !== Boolean(d.unicode_android_guard)) diffs.push('unicode_guard');
  if (Boolean(a.mutation_guard) !== Boolean(d.mutation_guard)) diffs.push('mutation_guard');
  if (a.timing_mask !== undefined && Boolean(a.timing_mask) !== Boolean(d.timing_mask)) diffs.push('timing_mask');

  const normSet = (arr) => [...new Set(arr.map((s) => s.trim().toLowerCase()).filter(Boolean))].sort().join('|');
  if (normSet(a.global_targets || []) !== normSet(d.global_targets || [])) diffs.push('global_targets');
  if (normSet(a.root_exemptions || []) !== normSet(d.exempt_root || [])) diffs.push('exempt_root');
  if (normSet(a.public_exemptions || []) !== normSet(d.exempt_public || [])) diffs.push('exempt_public');

  return {
    hasDiff: diffs.length > 0,
    summary: diffs.length ? `Changed: ${diffs.join(', ')}` : 'Draft matches live kernel policy',
  };
}

function setupLazyIcons(container) {
  if (iconObserver) iconObserver.disconnect();
  iconObserver = new IntersectionObserver(
    (entries, obs) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const img = entry.target;
        const src = img.dataset.src;
        if (src) {
          img.onload = () => {
            img.classList.add('loaded');
            const fb = img.previousElementSibling;
            if (fb) fb.style.display = 'none';
          };
          img.onerror = () => {
            img.style.display = 'none';
          };
          img.src = src;
        }
        obs.unobserve(img);
      });
    },
    { rootMargin: '120px', threshold: 0.05 }
  );
  container.querySelectorAll('img.app-icon-img[data-src]').forEach((img) => iconObserver.observe(img));
}

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderConfigList() {
  const d = state.draft;
  const container = document.getElementById('appListContainer');
  const q = state.appQuery.toLowerCase();
  const list = state.apps.filter((app) => {
    if (PROTECTED_STORAGE_PKGS.has(app.pkg)) return false;
    const hasGlobal = d.global_packages.includes(app.pkg);
    const spec = d.pkg_rules[app.pkg] || [];
    const isConfigured = hasGlobal || spec.length > 0;
    if (state.appFilter === 'configured' && !isConfigured) return false;
    if (state.appFilter === 'user' && app.isSys) return false;
    if (state.appFilter === 'system' && !app.isSys) return false;
    if (q && !app.pkg.toLowerCase().includes(q) && !app.label.toLowerCase().includes(q) && !String(app.uid).includes(q)) {
      return false;
    }
    return true;
  });

  list.sort((a, b) => {
    const ac = d.global_packages.includes(a.pkg) || (d.pkg_rules[a.pkg] || []).length > 0 ? 1 : 0;
    const bc = d.global_packages.includes(b.pkg) || (d.pkg_rules[b.pkg] || []).length > 0 ? 1 : 0;
    if (ac !== bc) return bc - ac;
    return a.label.localeCompare(b.label);
  });

  if (list.length === 0) {
    container.innerHTML = `<div class="empty-state">No matching applications</div>`;
    return;
  }

  container.innerHTML = list
    .map((app) => {
      const hasGlobal = d.global_packages.includes(app.pkg);
      const specCnt = (d.pkg_rules[app.pkg] || []).length;
      const tags = [];
      if (hasGlobal) tags.push(`<span class="status-tag primary">Global</span>`);
      if (specCnt > 0) tags.push(`<span class="status-tag ok">+${specCnt}</span>`);
      const letter = escapeHtml((app.label || app.pkg).charAt(0).toUpperCase());
      const iconHtml = app.hasKsuIcon
        ? `<img class="app-icon-img" data-src="ksu://icon/${escapeHtml(app.pkg)}" alt="" />`
        : '';
      return `
        <div class="list-item clickable ripple-element app-row" data-pkg="${escapeHtml(app.pkg)}" role="button" tabindex="0">
          <div class="app-icon-wrap">
            <span class="app-icon-fallback">${letter}</span>
            ${iconHtml}
          </div>
          <div class="item-body">
            <div class="item-title">${escapeHtml(app.label)}</div>
            <div class="item-sub">${escapeHtml(app.pkg)}</div>
            <div class="item-sub">UID ${app.uid}${app.isSys ? ' · System' : ''}${app.version ? ` · ${escapeHtml(app.version)}` : ''}</div>
          </div>
          ${tags.join(' ')}
          <svg class="chevron" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>
        </div>
      `;
    })
    .join('');

  setupLazyIcons(container);
  bindRipples(container);

  container.querySelectorAll('.app-row').forEach((row) => {
    row.addEventListener('click', () => {
      openSubpage('app-detail', row.dataset.pkg);
    });
  });
}

function populateGlobalForm() {
  const d = state.draft;
  document.getElementById('optHideAllRoot').checked = d.hide_all_root;
  document.getElementById('optHideAllPublic').checked = d.hide_all_public;
  document.getElementById('txtGlobalTargets').value = d.global_targets.join('\n');
  document.getElementById('txtGlobalPackages').value = d.global_packages.join('\n');
  document.getElementById('txtExemptRoot').value = d.exempt_root.join('\n');
  document.getElementById('txtExemptPublic').value = d.exempt_public.join('\n');
}

function readGlobalFormIntoDraft() {
  const d = state.draft;
  d.hide_all_root = document.getElementById('optHideAllRoot').checked;
  d.hide_all_public = document.getElementById('optHideAllPublic').checked;
  /* Zero-side-effect kernel protections stay silently enabled by default */
  d.unicode_android_guard = true;
  d.mutation_guard = true;
  d.casefold_match = true;
  d.strip_ignorables = true;
  d.timing_mask = true;
  d.global_targets = parseLines(document.getElementById('txtGlobalTargets').value);
  d.global_packages = parseLines(document.getElementById('txtGlobalPackages').value)
    .filter((pkg) => !PROTECTED_STORAGE_PKGS.has(pkg));
  d.exempt_root = parseLines(document.getElementById('txtExemptRoot').value);
  d.exempt_public = parseLines(document.getElementById('txtExemptPublic').value);
}

function populateAppDetailForm(pkg) {
  const app = state.apps.find((a) => a.pkg === pkg);
  const label = app ? app.label : pkg;
  document.getElementById('detailAppLabel').textContent = label;
  document.getElementById('detailPkgName').textContent = pkg;
  document.getElementById('detailPkgMeta').textContent =
    `UID: ${app ? app.uid : 'unknown'}${app && app.version ? ` · ${app.version}` : ''}`;

  const letterEl = document.getElementById('detailAppLetter');
  const imgEl = document.getElementById('detailAppIconImg');
  letterEl.textContent = label.charAt(0).toUpperCase();
  letterEl.style.display = 'flex';
  imgEl.classList.remove('loaded');
  imgEl.style.display = 'block';
  if (app && app.hasKsuIcon) {
    imgEl.onload = () => {
      imgEl.classList.add('loaded');
      letterEl.style.display = 'none';
    };
    imgEl.onerror = () => {
      imgEl.style.display = 'none';
    };
    imgEl.src = `ksu://icon/${pkg}`;
  } else {
    imgEl.removeAttribute('src');
    imgEl.style.display = 'none';
  }

  document.getElementById('optAppInheritGlobal').checked = state.draft.global_packages.includes(pkg);
  document.getElementById('txtAppTargets').value = (state.draft.pkg_rules[pkg] || []).join('\n');
}

function readAppDetailIntoDraft(pkg) {
  const inherit = document.getElementById('optAppInheritGlobal').checked;
  const idx = state.draft.global_packages.indexOf(pkg);
  if (inherit && idx < 0) state.draft.global_packages.push(pkg);
  if (!inherit && idx >= 0) state.draft.global_packages.splice(idx, 1);

  const targets = parseLines(document.getElementById('txtAppTargets').value);
  if (targets.length > 0) state.draft.pkg_rules[pkg] = targets;
  else delete state.draft.pkg_rules[pkg];
}

function renderProbeUidSelect() {
  const sel = document.getElementById('probeUidSelect');
  const manual = document.getElementById('probeUidManual');
  const prev = manual.value || '0';
  const opts = [`<option value="0">0 — root (baseline)</option>`];
  for (const app of state.apps) {
    const configured = state.draft.global_packages.includes(app.pkg) || (state.draft.pkg_rules[app.pkg] || []).length > 0;
    opts.push(`<option value="${app.uid}">${app.uid} — ${escapeHtml(app.label)} (${escapeHtml(app.pkg)})${configured ? ' ★' : ''}</option>`);
  }
  sel.innerHTML = opts.join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

/* ==================== Data Operations ==================== */
async function saveAndApplyConfig() {
  if (state.subpage === 'global-config') readGlobalFormIntoDraft();
  if (state.subpage === 'app-detail' && state.detailPkg) readAppDetailIntoDraft(state.detailPkg);

  const ini = serializeConfigIni(state.draft);
  if (!state.isDemo) {
    const bytes = new TextEncoder().encode(ini);
    let bin = '';
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    const b64 = btoa(bin);
    await runCmd(`mkdir -p /data/adb/fuseveil && printf '%s' ${shQuote(b64)} | base64 -d > ${CFG_FILE}`);
    const res = await runCmd(`sh ${SYNC_SH} apply`);
    if (res.errno !== 0) {
      showToast(`Apply failed: ${res.stderr || res.stdout}`);
      return;
    }
  }
  showToast(t('toast_applied'));
  if (state.subpage) {
    closeSubpage();
  }
  await refreshAll();
}

async function refreshAll() {
  const refreshBtn = document.getElementById('refreshBtn');
  refreshBtn.classList.add('spinning');
  try {
    const [stRes, envRes, dumpRes, cfgRes, apps] = await Promise.all([
      runCmd(`${FVCTL} status`),
      runCmd(`sh ${SYNC_SH} env-info`),
      runCmd(`${FVCTL} dump`),
      runCmd(`sh ${SYNC_SH} get-config`),
      loadInstalledApps(),
    ]);

    document.getElementById('demoBanner').classList.toggle('hidden', !state.isDemo);

    try { state.status = JSON.parse(stRes.stdout); } catch { state.status = { loaded: false }; }
    try { state.env = JSON.parse(envRes.stdout); } catch { state.env = null; }
    try { state.applied = JSON.parse(dumpRes.stdout); } catch { state.applied = { ok: false }; }

    if (cfgRes.errno === 0 && cfgRes.stdout.trim()) {
      state.draft = parseConfigIni(cfgRes.stdout);
    }
    if (apps.length > 0) {
      state.apps = apps;
    }

    renderHome();
    renderConfigList();
    renderProbeUidSelect();
  } finally {
    setTimeout(() => refreshBtn.classList.remove('spinning'), 260);
  }
}

async function runProbe(op, overrideUid = null) {
  const uid = overrideUid !== null ? overrideUid : Number(document.getElementById('probeUidManual').value || 0);
  const p1 = document.getElementById('probePath1').value.trim();
  const p2 = document.getElementById('probePath2').value.trim();
  const cmd =
    op === 'rename'
      ? `${FVCTL} probe rename ${uid} ${shQuote(p1)} ${shQuote(p2)}`
      : `${FVCTL} probe ${op} ${uid} ${shQuote(p1)}`;
  const res = await runCmd(cmd);
  const box = document.getElementById('probeOutput');
  const stamp = new Date().toLocaleTimeString();
  const out = `[${stamp}] ${res.stdout || res.stderr || '(no output)'}\n`;
  box.textContent = (box.textContent === t('probe_output_empty') ? '' : `${box.textContent}\n`) + out.trimEnd();
  box.scrollTop = box.scrollHeight;
}

/* ==================== Modal Helper (History-Aware) ==================== */
function showDiffModalElement() {
  const modal = document.getElementById('diffModal');
  document.getElementById('diffSummaryBox').textContent = computeDraftVsAppliedDiff().summary;
  document.getElementById('appliedSnapshotPre').textContent = JSON.stringify(state.applied || {}, null, 2);
  modal.classList.add('open');
  modal.setAttribute('aria-hidden', 'false');
  state.modalOpen = true;
}

function hideDiffModalElement() {
  const modal = document.getElementById('diffModal');
  modal.classList.remove('open');
  modal.setAttribute('aria-hidden', 'true');
  state.modalOpen = false;
}

function openDiffModal() {
  if (state.modalOpen) return;
  showDiffModalElement();
  pushNavHistory(buildNavState(state.activeTab, state.subpage, state.detailPkg, true));
}

function closeDiffModal() {
  if (!state.modalOpen) return;
  if (history.state?.fvNav && history.state.fvModal) {
    history.back();
    return;
  }
  hideDiffModalElement();
}

/* ==================== Event Wiring ==================== */
function bindEvents() {
  window.addEventListener('popstate', handlePopState);

  window.addEventListener(
    'scroll',
    () => {
      isScrolling = true;
      clearTimeout(scrollTimer);
      scrollTimer = setTimeout(() => { isScrolling = false; }, 180);
      document.getElementById('topbar').classList.toggle('scrolled', window.scrollY > 4);
    },
    { passive: true }
  );

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      navigateTab(btn.dataset.tab);
    });
  });

  document.getElementById('backBtn').addEventListener('click', closeSubpage);

  document.getElementById('saveSubpageBtn').addEventListener('click', saveAndApplyConfig);
  document.getElementById('refreshBtn').addEventListener('click', refreshAll);

  document.getElementById('masterEnableToggle').addEventListener('change', async (e) => {
    const en = e.target.checked;
    state.draft.enabled = en;
    await runCmd(`${FVCTL} ${en ? 'enable' : 'disable'}`);
    await saveAndApplyConfig();
  });

  document.getElementById('btnQuickApply').addEventListener('click', saveAndApplyConfig);
  document.getElementById('btnQuickReload').addEventListener('click', async () => {
    await runCmd(`sh ${SYNC_SH} reload-ko`);
    showToast(t('toast_reloaded'));
    await refreshAll();
  });

  document.getElementById('topGlobalConfigBtn').addEventListener('click', () => {
    openSubpage('global-config');
  });

  document.getElementById('btnRestoreDefaults').addEventListener('click', () => {
    state.draft = defaultConfig();
    populateGlobalForm();
    showToast('Defaults loaded into draft');
  });

  document.getElementById('appSearchInput').addEventListener('input', (e) => {
    state.appQuery = e.target.value;
    renderConfigList();
  });

  document.querySelectorAll('#appFilterChips .filter-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.appFilter = chip.dataset.filter;
      document.querySelectorAll('#appFilterChips .filter-chip').forEach((c) =>
        c.classList.toggle('active', c === chip)
      );
      renderConfigList();
    });
  });

  // Diff bottom sheet modal
  const modal = document.getElementById('diffModal');
  document.getElementById('btnOpenAppliedDiff').addEventListener('click', openDiffModal);
  document.getElementById('btnCloseDiff').addEventListener('click', closeDiffModal);
  modal.addEventListener('click', (e) => {
    if (e.target === modal) closeDiffModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && modal.classList.contains('open')) closeDiffModal();
  });
  document.getElementById('btnRefreshApplied').addEventListener('click', async () => {
    await refreshAll();
    document.getElementById('diffSummaryBox').textContent = computeDraftVsAppliedDiff().summary;
    document.getElementById('appliedSnapshotPre').textContent = JSON.stringify(state.applied || {}, null, 2);
  });
  document.getElementById('btnModalApply').addEventListener('click', async () => {
    await saveAndApplyConfig();
    closeDiffModal();
  });

  // Probe controls
  document.getElementById('probeUidSelect').addEventListener('change', (e) => {
    document.getElementById('probeUidManual').value = e.target.value;
  });
  document.querySelectorAll('[data-probe]').forEach((btn) => {
    btn.addEventListener('click', () => runProbe(btn.dataset.probe));
  });
  document.getElementById('btnCompareRootUid').addEventListener('click', async () => {
    const targetUid = Number(document.getElementById('probeUidManual').value || 0);
    await runProbe('stat', 0);
    if (targetUid !== 0) await runProbe('stat', targetUid);
  });
  document.getElementById('btnInsertZwj').addEventListener('click', () => {
    const el = document.getElementById('probePath1');
    el.value = el.value.replace(/\/([^/]+)$/, (_m, seg) => `/${seg[0] || ''}\u200D${seg.slice(1)}`);
  });
  document.getElementById('btnInsertZwsp').addEventListener('click', () => {
    const el = document.getElementById('probePath1');
    el.value = el.value.replace(/\/([^/]+)$/, (_m, seg) => `/${seg[0] || ''}\u200B${seg.slice(1)}`);
  });
  document.getElementById('btnResetProbePath').addEventListener('click', () => {
    document.getElementById('probePath1').value = '/storage/emulated/0/MT2';
    document.getElementById('probePath2').value = '/storage/emulated/0/MT2_moved';
  });
  document.getElementById('btnProbeAndroidData').addEventListener('click', () => {
    document.getElementById('probePath1').value = '/storage/emulated/0/And\u200Droid/data';
  });
  document.getElementById('btnClearProbeOut').addEventListener('click', () => {
    document.getElementById('probeOutput').textContent = t('probe_output_empty');
  });
  document.getElementById('btnCopyProbeOut').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('probeOutput').textContent);
      showToast(t('toast_copied'));
    } catch {}
  });

  // Settings
  document.querySelectorAll('#uiStyleControl button').forEach((b) => {
    b.addEventListener('click', () => {
      state.uiStyle = b.dataset.style;
      localStorage.setItem('fv_ui_style', state.uiStyle);
      applyPreferences();
    });
  });
  document.querySelectorAll('#themeControl button').forEach((b) => {
    b.addEventListener('click', () => {
      state.theme = b.dataset.themeVal;
      localStorage.setItem('fv_theme', state.theme);
      applyPreferences();
    });
  });
  document.querySelectorAll('#langControl button').forEach((b) => {
    b.addEventListener('click', () => {
      state.lang = b.dataset.lang;
      localStorage.setItem('fv_lang', state.lang);
      applyPreferences();
      showPage('tab', { restoreScroll: true });
      renderHome();
    });
  });

  document.getElementById('btnResetStats').addEventListener('click', async () => {
    await runCmd(`${FVCTL} reset-stats`);
    showToast(t('toast_stats_reset'));
    await refreshAll();
  });
  document.getElementById('btnClearPolicy').addEventListener('click', async () => {
    await runCmd(`${FVCTL} clear`);
    showToast(t('toast_cleared'));
    await refreshAll();
  });
}

function bootWebUI() {
  try {
    fullScreen(true);
    void enableEdgeToEdge(true).catch(() => false);
  } catch {
    // Older hosts may omit fullScreen/enableEdgeToEdge
  }

  initHistory();
  applyPreferences();
  bindRipples();
  bindEvents();
  showPage('tab');
  refreshAll();
}

bootWebUI();
