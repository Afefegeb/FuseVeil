// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil kernel module entry point (KShunt Hub Leaf Client).
 *
 * Binds at runtime to kshunt.ko via kallsyms_lookup_name("ksh_hub_api_v1")
 * with zero compile-time cross-module Module.symvers linkage:
 *  - Registers the 4 shared VFS hooks (iterate_dir, filename_lookup,
 *    do_filp_open, path_openat) through KShunt's priority-sorted RCU chain.
 *  - Attaches the 10 FuseVeil-exclusive hooks through KShunt's unified
 *    full-.text raw patcher and shared 32-slot Tier-2 BTI-safe veneer pool.
 *  - Acquires KShunt's pure-kernel isolatedProcess (90000..99999) host
 *    attribution service for seamless dirfd-pass isolation defense.
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 */

#include "kernel.h"

#if !defined(__aarch64__)
#error "FuseVeil kernel module targets ARM64 (aarch64) only"
#endif

#ifdef pr_fmt
#undef pr_fmt
#define pr_fmt(fmt) "fuseveil: " fmt
#endif

static unsigned long kallsyms_lookup_name_fn = 0;
module_param(kallsyms_lookup_name_fn, ulong, 0000);
MODULE_PARM_DESC(kallsyms_lookup_name_fn, "Optional kallsyms_lookup_name address");

#include "fv_hooks.c"

/* =========================================================================
 * KShunt Client State & Exclusive Raw Hook Caller Filters
 * ========================================================================= */

static void *fv_vfs_handle;
static void *fv_raw_handles[FV_RAW_SLOT_COUNT];

static bool fv_filter_user_path_at(const char *sym, void *ctx)
{
	(void)ctx;
	if (!sym || !sym[0])
		return false;
	if (strstarts(sym, "user_path_at") ||
	    strstarts(sym, "path_mount") ||
	    strstarts(sym, "do_mount") ||
	    strstarts(sym, "do_move_mount") ||
	    strstarts(sym, "do_umount") ||
	    strstarts(sym, "init_"))
		return false;
	return true;
}

static bool fv_filter_do_sys_open(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && sym[0] && !strstarts(sym, "do_sys_open");
}

static bool fv_filter_do_mkdirat(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && !strstarts(sym, "do_mkdirat") && strstr(sym, "mkdir") != NULL;
}

static bool fv_filter_do_mknodat(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && !strstarts(sym, "do_mknodat") && strstr(sym, "mknod") != NULL;
}

static bool fv_filter_do_unlinkat(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && !strstarts(sym, "do_unlinkat") && strstr(sym, "unlink") != NULL;
}

static bool fv_filter_do_rmdir(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && !strstarts(sym, "do_rmdir") &&
	       (strstr(sym, "unlink") != NULL || strstr(sym, "rmdir") != NULL);
}

static bool fv_filter_do_renameat2(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && !strstarts(sym, "do_renameat2") &&
	       !strstarts(sym, "filename_renameat2") &&
	       strstr(sym, "rename") != NULL;
}

static bool fv_filter_vfs_getattr(const char *sym, void *ctx)
{
	(void)ctx;
	return sym && !strstarts(sym, "vfs_getattr") && strstr(sym, "stat") != NULL;
}

struct fv_raw_hook_spec {
	enum fv_raw_slot_id slot;
	uint32_t hook_bit;
	bool check_putname;
	const char *name;
	const char *sym_names[2];
	uintptr_t orig_stub_addr;
	uintptr_t hook_fn_addr;
	ksh_caller_filter_fn filter;
};

static void fv_free_inflight_counters(void)
{
	unsigned int s;

	for (s = 0; s < FV_RAW_SLOT_COUNT; s++) {
		if (fv_raw_inflight[s]) {
			free_percpu(fv_raw_inflight[s]);
			fv_raw_inflight[s] = NULL;
		}
	}
}

static int fv_alloc_inflight_counters(void)
{
	unsigned int s;

	for (s = 0; s < FV_RAW_SLOT_COUNT; s++) {
		fv_raw_inflight[s] = alloc_percpu(long);
		if (!fv_raw_inflight[s]) {
			fv_free_inflight_counters();
			return -ENOMEM;
		}
	}
	return 0;
}

static void fv_detach_all_hooks(void)
{
	unsigned int s;

	for (s = 0; s < FV_RAW_SLOT_COUNT; s++) {
		if (fv_raw_handles[s]) {
			ksh_api_raw_detach_hook(fv_ksh_api, fv_raw_handles[s],
						fv_raw_inflight[s]);
			fv_raw_handles[s] = NULL;
		}
	}

	if (fv_vfs_handle) {
		ksh_api_vfs_unregister(fv_ksh_api, fv_vfs_handle);
		fv_vfs_handle = NULL;
	}

	WRITE_ONCE(fv_active_hook_mask, 0);
	WRITE_ONCE(fv_total_patched_callsites, 0);
	WRITE_ONCE(fv_installed_veneers, 0);
}

static int fv_install_all_hooks(void)
{
	const struct fv_raw_hook_spec specs[FV_RAW_SLOT_COUNT] = {
		[FV_RAW_USER_PATH_AT] = {
			.slot = FV_RAW_USER_PATH_AT,
			.hook_bit = FV_HOOK_USER_PATH_AT,
			.check_putname = false,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 11, 0)
			.name = "fv_user_path_at_empty",
			.sym_names = { "user_path_at_empty", NULL },
#else
			.name = "fv_user_path_at",
			.sym_names = { "user_path_at", NULL },
#endif
			.orig_stub_addr = (uintptr_t)&fv_orig_user_path_at,
			.hook_fn_addr = (uintptr_t)&fv_hook_user_path_at,
			.filter = fv_filter_user_path_at,
		},
		[FV_RAW_DO_SYS_OPEN] = {
			.slot = FV_RAW_DO_SYS_OPEN,
			.hook_bit = FV_HOOK_DO_SYS_OPEN,
			.check_putname = false,
			.name = "fv_do_sys_open",
			.sym_names = { "do_sys_open", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_sys_open,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_sys_open,
			.filter = fv_filter_do_sys_open,
		},
		[FV_RAW_DO_SYS_OPENAT2] = {
			.slot = FV_RAW_DO_SYS_OPENAT2,
			.hook_bit = FV_HOOK_DO_SYS_OPENAT2,
			.check_putname = false,
			.name = "fv_do_sys_openat2",
			.sym_names = { "do_sys_openat2", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_sys_openat2,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_sys_openat2,
			.filter = fv_filter_do_sys_open,
		},
		[FV_RAW_DO_MKDIRAT] = {
			.slot = FV_RAW_DO_MKDIRAT,
			.hook_bit = FV_HOOK_DO_MKDIRAT,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.name = "fv_do_mkdirat",
			.sym_names = { "do_mkdirat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_mkdirat,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_mkdirat,
			.filter = fv_filter_do_mkdirat,
		},
		[FV_RAW_DO_MKNODAT] = {
			.slot = FV_RAW_DO_MKNODAT,
			.hook_bit = FV_HOOK_DO_MKNODAT,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.name = "fv_do_mknodat",
			.sym_names = { "do_mknodat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_mknodat,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_mknodat,
			.filter = fv_filter_do_mknodat,
		},
		[FV_RAW_DO_UNLINKAT] = {
			.slot = FV_RAW_DO_UNLINKAT,
			.hook_bit = FV_HOOK_DO_UNLINKAT,
			.check_putname = true,
			.name = "fv_do_unlinkat",
			.sym_names = { "do_unlinkat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_unlinkat,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_unlinkat,
			.filter = fv_filter_do_unlinkat,
		},
		[FV_RAW_DO_RMDIR] = {
			.slot = FV_RAW_DO_RMDIR,
			.hook_bit = FV_HOOK_DO_RMDIR,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.name = "fv_do_rmdir",
			.sym_names = { "do_rmdir", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_rmdir,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_rmdir,
			.filter = fv_filter_do_rmdir,
		},
		[FV_RAW_DO_RENAMEAT2] = {
			.slot = FV_RAW_DO_RENAMEAT2,
			.hook_bit = FV_HOOK_DO_RENAMEAT2,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.name = "fv_do_renameat2",
			.sym_names = { "do_renameat2", "filename_renameat2" },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_renameat2,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_renameat2,
			.filter = fv_filter_do_renameat2,
		},
		[FV_RAW_VFS_GETATTR] = {
			.slot = FV_RAW_VFS_GETATTR,
			.hook_bit = FV_HOOK_VFS_GETATTR,
			.check_putname = false,
			.name = "fv_vfs_getattr",
			.sym_names = { "vfs_getattr", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_vfs_getattr,
			.hook_fn_addr = (uintptr_t)&fv_hook_vfs_getattr,
			.filter = fv_filter_vfs_getattr,
		},
		[FV_RAW_VFS_GETATTR_NOSEC] = {
			.slot = FV_RAW_VFS_GETATTR_NOSEC,
			.hook_bit = FV_HOOK_VFS_GETATTR_NOSEC,
			.check_putname = false,
			.name = "fv_vfs_getattr_nosec",
			.sym_names = { "vfs_getattr_nosec", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_vfs_getattr_nosec,
			.hook_fn_addr = (uintptr_t)&fv_hook_vfs_getattr_nosec,
			.filter = fv_filter_vfs_getattr,
		},
	};

	uint32_t mask = 0;
	uint32_t total_sites = 0;
	unsigned int s;
	int ret;

	/* 1. Register 4 shared VFS chain hooks with KShunt Hub (priority = 10) */
	ret = ksh_api_vfs_register(fv_ksh_api, &fv_vfs_ops, &fv_vfs_handle);
	if (ret) {
		pr_err("KShunt vfs_register failed: %d\n", ret);
		return ret;
	}
	mask |= FV_HOOK_ITERATE_DIR | FV_HOOK_FILENAME_LOOKUP |
		FV_HOOK_DO_FILP_OPEN | FV_HOOK_PATH_OPENAT;
	total_sites += 4U;

	/* 2. Attach 10 FuseVeil-exclusive hooks via KShunt shared veneer/raw engine */
	for (s = 0; s < FV_RAW_SLOT_COUNT; s++) {
		bool scanned_putname = false;
		unsigned int patched = 0;
		struct ksh_raw_hook_desc desc = {
			.name = specs[s].name,
			.sym_names = { specs[s].sym_names[0], specs[s].sym_names[1] },
			.orig_stub_addr = specs[s].orig_stub_addr,
			.hook_fn_addr = specs[s].hook_fn_addr,
			.caller_filter = specs[s].filter,
			.filter_ctx = NULL,
			.allow_b_and_bl = true,
			.check_putname_consumer = specs[s].check_putname,
			.consumes_filename_out = &scanned_putname,
			.patched_cnt_out = &patched,
		};

		ret = ksh_api_raw_attach_hook(fv_ksh_api, &desc, &fv_raw_handles[s]);
		if (ret == -ENOENT) {
			/* Optional hook absent or fully ThinLTO-inlined on this KMI */
			continue;
		}
		if (ret) {
			pr_err("KShunt raw_attach_hook '%s' failed: %d\n", specs[s].name, ret);
			fv_detach_all_hooks();
			return ret;
		}

		if (specs[s].check_putname) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 15, 0)
			fv_slot_consumes_filename[s] = true;
#else
			fv_slot_consumes_filename[s] = scanned_putname;
#endif
		}
		mask |= specs[s].hook_bit;
		total_sites += patched;
	}

	WRITE_ONCE(fv_backend_type, FV_BACKEND_KSHUNT);
	WRITE_ONCE(fv_active_hook_mask, mask);
	WRITE_ONCE(fv_total_patched_callsites, total_sites);
	pr_info("active! backend=kshunt (hub_build=%u) hook_mask=0x%x sites=%u iso=%d\n",
		fv_ksh_api->build_ver, mask, total_sites, fv_iso_acquired ? 1 : 0);
	return 0;
}

static int __init fuseveil_init(void)
{
	int ret;

	BUILD_BUG_ON(sizeof(FV_CTL_MAGIC_PATH) - 1 != FV_CTL_MAGIC_PATH_LEN);
	BUILD_BUG_ON(sizeof(struct fv_iso_pkg_entry) != sizeof(struct ksh_iso_pkg_entry));

	fv_boot_salt = get_random_u64();
	if (!fv_boot_salt)
		fv_boot_salt = (u64)ktime_get_ns() ^ 0x9e3779b97f4a7c15ULL;

	fv_ksh_api = ksh_client_bind_auto(kallsyms_lookup_name_fn,
					  KSH_HUB_ABI_VER, sizeof(*fv_ksh_api));
	if (!fv_ksh_api) {
		pr_err("failed to bind KShunt Hub (%s); ensure kshunt.ko is loaded first\n",
		       KSH_HUB_API_SYMBOL);
		return -ENOENT;
	}

	fv_putname_fn = ksh_client_unwrap_cfi_jt(
		ksh_api_kallsyms_lookup(fv_ksh_api, "putname"));

	ret = fv_alloc_inflight_counters();
	if (ret) {
		ksh_client_unbind(fv_ksh_api);
		fv_ksh_api = NULL;
		return ret;
	}

	ret = fv_policy_install_default();
	if (ret) {
		fv_free_inflight_counters();
		ksh_client_unbind(fv_ksh_api);
		fv_ksh_api = NULL;
		return ret;
	}

	if (ksh_api_iso_acquire(fv_ksh_api) == 0)
		fv_iso_acquired = true;
	else
		pr_warn("KShunt iso_acquire unavailable; continuing without isolatedProcess attribution\n");

	ret = fv_install_all_hooks();
	if (ret) {
		if (fv_iso_acquired) {
			ksh_api_iso_release(fv_ksh_api);
			fv_iso_acquired = false;
		}
		fv_policy_destroy_all();
		fv_free_inflight_counters();
		ksh_client_unbind(fv_ksh_api);
		fv_ksh_api = NULL;
		return ret;
	}

	return 0;
}

static void __exit fuseveil_exit(void)
{
	fv_detach_all_hooks();
	fv_free_inflight_counters();

	if (fv_iso_acquired) {
		ksh_api_iso_release(fv_ksh_api);
		fv_iso_acquired = false;
	}

	fv_policy_destroy_all();
	WRITE_ONCE(fv_backend_type, FV_BACKEND_NONE);

	ksh_client_unbind(fv_ksh_api);
	fv_ksh_api = NULL;
	pr_info("unloaded cleanly via KShunt Hub\n");
}

module_init(fuseveil_init);
module_exit(fuseveil_exit);

#ifdef MODULE_IMPORT_NS
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("FuseVeil Contributors");
MODULE_DESCRIPTION("Kernel VFS/FUSE storage visibility policy engine (KShunt client)");
MODULE_VERSION("0.1.9");
