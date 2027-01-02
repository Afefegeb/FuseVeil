// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil kernel module entry point (KShunt Hub Leaf Client).
 *
 * Binds at runtime to kshunt.ko via kallsyms_lookup_name("ksh_hub_api_v1")
 * with zero compile-time cross-module Module.symvers linkage:
 *  - Registers the 6 shared VFS hooks (iterate_dir, user_path_at,
 *    filename_lookup, do_filp_open, path_openat, vfs_getattr/vfs_getattr_nosec)
 *    through KShunt's priority-sorted RCU chain (with ABI v2 fallback to 5 hooks).
 *  - Registers do_sys_open / do_sys_openat2 via KShunt v2.0.0 generic dynamic
 *    symbol chains (priority = 10, with automatic ABI v2/v3 raw-hook fallback).
 *  - Attaches the 5 FuseVeil-exclusive mutation hooks through KShunt's unified
 *    full-.text raw patcher and shared 64-slot Tier-2 BTI-safe veneer pool.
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
static void *fv_chain_handles[FV_CHAIN_SLOT_COUNT];
static void *fv_raw_handles[FV_RAW_SLOT_COUNT];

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

	for (s = 0; s < FV_CHAIN_SLOT_COUNT; s++) {
		if (fv_chain_handles[s]) {
			ksh_api_chain_unregister(fv_ksh_api, fv_chain_handles[s]);
			fv_chain_handles[s] = NULL;
		}
	}

	if (fv_vfs_handle) {
		ksh_api_vfs_unregister(fv_ksh_api, fv_vfs_handle);
		fv_vfs_handle = NULL;
	}

	WRITE_ONCE(fv_active_hook_mask, 0);
	WRITE_ONCE(fv_total_patched_callsites, 0);
}

static int fv_install_all_hooks(void)
{
	const struct fv_raw_hook_spec specs[FV_RAW_SLOT_COUNT] = {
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
	};

	uint32_t mask = 0;
	uint32_t total_sites = 0;
	struct ksh_hub_stats kstats;
	unsigned int s;
	int ret;

	/* 1. Register shared VFS chain hooks with KShunt Hub (priority = 10) */
	if (fv_ksh_api->abi_ver >= 3U) {
		ret = ksh_api_vfs_register_ex(fv_ksh_api, &fv_vfs_ops,
					      sizeof(fv_vfs_ops), &fv_vfs_handle);
		if (ret) {
			pr_err("KShunt vfs_register_ex failed: %d\n", ret);
			return ret;
		}
		mask |= FV_HOOK_ITERATE_DIR | FV_HOOK_USER_PATH_AT |
			FV_HOOK_FILENAME_LOOKUP | FV_HOOK_DO_FILP_OPEN |
			FV_HOOK_PATH_OPENAT | FV_HOOK_VFS_GETATTR |
			FV_HOOK_VFS_GETATTR_NOSEC;
		total_sites += 6U;
	} else {
		ret = ksh_api_vfs_register_ex(fv_ksh_api, &fv_vfs_ops,
					      KSH_VFS_OPS_V2_SIZE, &fv_vfs_handle);
		if (ret) {
			pr_err("KShunt vfs_register_ex (v2) failed: %d\n", ret);
			return ret;
		}
		pr_warn("KShunt Hub abi_ver=%u < 3 (v1.2.0); skipping shared vfs_getattr st_nlink adjustment\n",
			fv_ksh_api->abi_ver);
		mask |= FV_HOOK_ITERATE_DIR | FV_HOOK_USER_PATH_AT |
			FV_HOOK_FILENAME_LOOKUP | FV_HOOK_DO_FILP_OPEN |
			FV_HOOK_PATH_OPENAT;
		total_sites += 5U;
	}

	/*
	 * 2. Register do_sys_open / do_sys_openat2 via KShunt v2.0.0 generic
	 *    dynamic symbol chains (priority = 10) so sibling leaves such as
	 *    fgetpriority can share them without callsite conflict. Fall back
	 *    to exclusive raw_attach_hook on older ABI v2/v3 hubs (-EOPNOTSUPP).
	 */
	{
		static const uint32_t chain_bits[FV_CHAIN_SLOT_COUNT] = {
			[FV_CHAIN_DO_SYS_OPEN] = FV_HOOK_DO_SYS_OPEN,
			[FV_CHAIN_DO_SYS_OPENAT2] = FV_HOOK_DO_SYS_OPENAT2,
		};
		bool open_use_raw[FV_CHAIN_SLOT_COUNT] = { false, false };

		for (s = 0; s < FV_CHAIN_SLOT_COUNT; s++) {
			ret = ksh_api_chain_register(fv_ksh_api, &fv_chain_open_ops[s],
						     KSH_CHAIN_OPS_V4_SIZE,
						     &fv_chain_handles[s]);
			if (ret == 0) {
				mask |= chain_bits[s];
				total_sites += 1U;
			} else if (ret == -ENOENT) {
				/* Optional open helper absent or fully inlined */
				continue;
			} else if (ret == -EOPNOTSUPP) {
				open_use_raw[s] = true;
			} else {
				pr_err("KShunt chain_register '%s' failed: %d\n",
				       fv_chain_open_ops[s].sym_names[0], ret);
				fv_detach_all_hooks();
				return ret;
			}
		}

		/* 3. Attach remaining exclusive raw hooks via KShunt raw engine */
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

			if (s == FV_RAW_DO_SYS_OPEN && !open_use_raw[FV_CHAIN_DO_SYS_OPEN])
				continue;
			if (s == FV_RAW_DO_SYS_OPENAT2 && !open_use_raw[FV_CHAIN_DO_SYS_OPENAT2])
				continue;

			ret = ksh_api_raw_attach_hook(fv_ksh_api, &desc, &fv_raw_handles[s]);
			if (ret == -ENOENT) {
				/* Optional hook absent or fully ThinLTO-inlined on this KMI */
				continue;
			}
			if (ret) {
				pr_err("KShunt raw_attach_hook '%s' failed: %d\n",
				       specs[s].name, ret);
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
	}

	WRITE_ONCE(fv_backend_type, FV_BACKEND_KSHUNT);
	WRITE_ONCE(fv_active_hook_mask, mask);
	WRITE_ONCE(fv_total_patched_callsites, total_sites);
	memset(&kstats, 0, sizeof(kstats));
	kstats.struct_size = sizeof(kstats);
	if (ksh_api_get_stats(fv_ksh_api, &kstats) != 0)
		kstats.active_veneers = 0;
	pr_info("active! backend=kshunt (abi=%u build=%u) hook_mask=0x%x sites=%u veneers=%u iso=%d\n",
		fv_ksh_api->abi_ver, fv_ksh_api->build_ver, mask, total_sites,
		kstats.active_veneers, fv_iso_acquired ? 1 : 0);
	return 0;
}

static int __init fuseveil_init(void)
{
	const size_t min_api_size =
		offsetof(struct ksh_hub_api, vfs_register_ex) +
		sizeof(fv_ksh_api->vfs_register_ex);
	int ret;

	BUILD_BUG_ON(sizeof(FV_CTL_MAGIC_PATH) - 1 != FV_CTL_MAGIC_PATH_LEN);
	BUILD_BUG_ON(sizeof(struct fv_iso_pkg_entry) != sizeof(struct ksh_iso_pkg_entry));

	fv_boot_salt = get_random_u64();
	if (!fv_boot_salt)
		fv_boot_salt = (u64)ktime_get_ns() ^ 0x9e3779b97f4a7c15ULL;

	fv_ksh_api = ksh_client_bind_auto(kallsyms_lookup_name_fn,
					  2U, min_api_size);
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
MODULE_VERSION("0.2.0");
