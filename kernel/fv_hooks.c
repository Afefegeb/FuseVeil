// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil VFS / FUSE visibility enforcement hooks.
 *
 * Covers:
 *  1. iterate_dir()      - directory enumeration (getdents64/getdents, cached & uncached FUSE)
 *  2. filename_lookup()  - stat/statx/access/readlink/xattr/chdir/inotify + cross-UID dcache filter
 *  3. do_filp_open()     - open/openat/openat2/execve (O_CREAT/O_TRUNC pre-check + post-open d_path)
 *  4. do_mkdirat()       - prevents EEXIST leak on hidden targets
 *  5. do_mknodat()       - prevents EEXIST leak on hidden targets
 *  6. do_unlinkat()      - blocks delete & existence leak on hidden targets
 *  7. do_rmdir()         - blocks rmdir & ENOTEMPTY/ENOTDIR leak on hidden targets
 *  8. do_renameat2()     - blocks rename from or onto hidden targets
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 */

#ifndef _FV_HOOKS_C
#define _FV_HOOKS_C

#include "kernel.h"
#include "arm64_branch_patch.h"
#include "fv_ctl.h"

/* Runtime-resolved putname() for consuming VFS mutation helpers (5.10 - 6.14) */
static uintptr_t fv_putname_fn = 0;

static __nocfi inline void fv_call_putname(struct filename *name)
{
	if (fv_putname_fn && name && !IS_ERR(name))
		((void (*)(struct filename *))fv_putname_fn)(name);
}

enum fv_hook_slot_id {
	FV_SLOT_ITERATE_DIR = 0,
	FV_SLOT_FILENAME_LOOKUP,
	FV_SLOT_DO_FILP_OPEN,
	FV_SLOT_DO_MKDIRAT,
	FV_SLOT_DO_MKNODAT,
	FV_SLOT_DO_UNLINKAT,
	FV_SLOT_DO_RMDIR,
	FV_SLOT_DO_RENAMEAT2,
	FV_SLOT_COUNT,
};

static bool fv_slot_consumes_filename[FV_SLOT_COUNT];

/*
 * Per-slot module-local trampolines patched to the real kernel functions at init.
 * Each stub is BTI-c compatible and supports both Tier-1 (1-insn B) and
 * long-range > +/-128MB (movz/movk x16; br x16) jumps.
 */
#define FV_ORIG_STUB_MAX_INSNS 5U

#define FV_DEFINE_ORIG_STUB(name) \
	__asm__ ( \
		"\n .text" \
		"\n .p2align 2" \
		"\n .global " #name \
		"\n " #name ":" \
		"\n hint #34" \
		"\n nop" \
		"\n nop" \
		"\n nop" \
		"\n nop" \
		"\n nop" \
		"\n brk #1" \
	)

FV_DEFINE_ORIG_STUB(fv_orig_iterate_dir);
FV_DEFINE_ORIG_STUB(fv_orig_filename_lookup);
FV_DEFINE_ORIG_STUB(fv_orig_do_filp_open);
FV_DEFINE_ORIG_STUB(fv_orig_do_mkdirat);
FV_DEFINE_ORIG_STUB(fv_orig_do_mknodat);
FV_DEFINE_ORIG_STUB(fv_orig_do_unlinkat);
FV_DEFINE_ORIG_STUB(fv_orig_do_rmdir);
FV_DEFINE_ORIG_STUB(fv_orig_do_renameat2);

extern int fv_orig_iterate_dir(struct file *file, struct dir_context *ctx);
extern int fv_orig_filename_lookup(int dfd, struct filename *name, unsigned int flags,
				   struct path *path, const struct path *root);
extern struct file *fv_orig_do_filp_open(int dfd, struct filename *pathname,
					 const struct open_flags *op);
extern int fv_orig_do_unlinkat(int dfd, struct filename *name);
extern int fv_orig_do_rmdir(int dfd, struct filename *name);

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 14, 0)
extern long fv_orig_do_mkdirat(int dfd, const char __user *pathname, umode_t mode);
extern long fv_orig_do_mknodat(int dfd, const char __user *filename, umode_t mode, unsigned int dev);
extern int fv_orig_do_renameat2(int olddfd, const char __user *oldname,
				int newdfd, const char __user *newname, unsigned int flags);
#else
extern int fv_orig_do_mkdirat(int dfd, struct filename *name, umode_t mode);
extern int fv_orig_do_mknodat(int dfd, struct filename *name, umode_t mode, unsigned int dev);
extern int fv_orig_do_renameat2(int olddfd, struct filename *from,
				int newdfd, struct filename *to, unsigned int flags);
#endif

/* =========================================================================
 * Fast UID / UTF-8 pre-filters (strictly non-sleeping)
 * ========================================================================= */

static inline bool fv_str_has_non_ascii(const char *s)
{
	if (!s)
		return false;
	while (*s) {
		if ((uint8_t)*s >= 0x80U)
			return true;
		s++;
	}
	return false;
}

static inline uint32_t fv_current_uid_val(void)
{
	return from_kuid_munged(&init_user_ns, current_uid());
}

/*
 * Fast lockless check: does `uid` need path inspection for this operation?
 * - Returns 2 if `uid` has an explicit/appId hide rule.
 * - Returns 1 if `uid` has no rule, but UNICODE_ANDROID_GUARD is enabled for apps.
 * - Returns 0 if completely exempt / disabled.
 */
static inline int fv_check_uid_interest(uint32_t uid, bool *mutation_guard_out)
{
	struct fv_policy_rcu *pol;
	int interest = 0;
	bool mut = false;

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol && pol->view.hdr && (pol->view.hdr->flags & FV_FLAG_ENABLED)) {
		uint32_t flags = pol->view.hdr->flags;

		mut = (flags & FV_FLAG_MUTATION_GUARD) != 0;
		if (fv_policy_find_rule(&pol->view, uid) != NULL)
			interest = 2;
		else if ((flags & FV_FLAG_UNICODE_ANDROID_GUARD) && uid >= FV_AID_APP_START)
			interest = 1;
	}
	rcu_read_unlock();

	if (mutation_guard_out)
		*mutation_guard_out = mut;
	return interest;
}

/*
 * Stack-first d_path() helper with automatic kmalloc(PATH_MAX) fallback
 * for deeply nested paths (> 512B). Caller must kfree(*heap_out) if non-NULL.
 */
static noinline const char *fv_path_to_str(const struct path *path,
					   char *stack_buf, size_t stack_sz,
					   char **heap_out, size_t *len_out)
{
	char *p;

	*heap_out = NULL;
	p = d_path(path, stack_buf, (int)stack_sz);
	if (!IS_ERR(p)) {
		*len_out = (size_t)((stack_buf + stack_sz - 1) - p);
		return p;
	}
	if (PTR_ERR(p) == -ENAMETOOLONG) {
		char *hbuf = kmalloc(PATH_MAX, GFP_KERNEL);

		if (!hbuf)
			return NULL;
		p = d_path(path, hbuf, PATH_MAX);
		if (!IS_ERR(p)) {
			*heap_out = hbuf;
			*len_out = (size_t)((hbuf + PATH_MAX - 1) - p);
			return p;
		}
		kfree(hbuf);
	}
	return NULL;
}

static noinline enum fv_match_result fv_match_resolved_path(uint32_t uid,
							    const struct path *path)
{
	char sbuf[512];
	char *hbuf = NULL;
	const char *p;
	size_t plen = 0;
	struct fv_policy_rcu *pol;
	enum fv_match_result res = FV_MATCH_NONE;

	p = fv_path_to_str(path, sbuf, sizeof(sbuf), &hbuf, &plen);
	if (!p || plen == 0)
		return FV_MATCH_NONE;

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol)
		res = fv_policy_match_abspath(&pol->view, uid, p, plen);
	rcu_read_unlock();

	kfree(hbuf);
	return res;
}

/*
 * Normalize a POSIX path containing '.' and '..' components into dst[0..cap-1].
 * Keeps leading '/' if input is absolute.
 */
static noinline size_t fv_collapse_dot_segments(const char *in, size_t in_len,
						char *dst, size_t cap)
{
	size_t i = 0;
	size_t out = 0;

	if (!in || cap < 2)
		return 0;

	if (in_len > 0 && in[0] == '/') {
		dst[out++] = '/';
		i = 1;
	}

	while (i < in_len) {
		size_t start, clen;

		while (i < in_len && in[i] == '/')
			i++;
		if (i >= in_len)
			break;
		start = i;
		while (i < in_len && in[i] != '/')
			i++;
		clen = i - start;

		if (clen == 1 && in[start] == '.')
			continue;

		if (clen == 2 && in[start] == '.' && in[start + 1] == '.') {
			if (out > 1) {
				if (dst[out - 1] == '/')
					out--;
				while (out > 1 && dst[out - 1] != '/')
					out--;
			}
			continue;
		}

		if (out > 0 && dst[out - 1] != '/') {
			if (out + 1 >= cap)
				return 0;
			dst[out++] = '/';
		}
		if (out + clen >= cap)
			return 0;
		memcpy(dst + out, in + start, clen);
		out += clen;
	}

	if (out > 1 && dst[out - 1] == '/')
		out--;
	dst[out] = '\0';
	return out;
}

/*
 * Resolve a raw (dfd, raw_name) request BEFORE modifying the filesystem
 * (or on error-remap) and classify whether it targets a hidden entry.
 *
 * Handles:
 *  - Absolute paths (/sdcard/..., /storage/emulated/0/..., /mnt/user/...)
 *  - Relative paths from AT_FDCWD (current->fs->pwd) or an open dirfd (fget)
 *  - '.' and '..' path traversal components
 *  - Arbitrary symlinks in the parent directory via fv_orig_filename_lookup()
 */
static noinline enum fv_match_result fv_classify_raw_at(uint32_t uid, int dfd,
							const char *raw_name)
{
	char base_sbuf[512];
	char *base_hbuf = NULL;
	char joined[768];
	char norm[768];
	size_t raw_len, norm_len;
	const char *base_str = NULL;
	size_t base_len = 0;
	struct fv_policy_rcu *pol;
	enum fv_match_result res = FV_MATCH_NONE;

	if (!raw_name || raw_name[0] == '\0')
		return FV_MATCH_NONE;

	raw_len = strnlen(raw_name, FV_MAX_PATH_LEN);
	if (raw_len == 0 || raw_len >= FV_MAX_PATH_LEN)
		return FV_MATCH_NONE;

	if (raw_name[0] == '/') {
		norm_len = fv_collapse_dot_segments(raw_name, raw_len, norm, sizeof(norm));
	} else {
		if (dfd == AT_FDCWD) {
			struct path pwd;

			get_fs_pwd(current->fs, &pwd);
			base_str = fv_path_to_str(&pwd, base_sbuf, sizeof(base_sbuf),
						  &base_hbuf, &base_len);
			path_put(&pwd);
		} else if (dfd >= 0) {
			struct file *df = fget(dfd);

			if (df) {
				base_str = fv_path_to_str(&df->f_path, base_sbuf, sizeof(base_sbuf),
							  &base_hbuf, &base_len);
				fput(df);
			}
		}

		if (!base_str || base_len == 0 || base_len + 1 + raw_len >= sizeof(joined)) {
			kfree(base_hbuf);
			return FV_MATCH_NONE;
		}
		memcpy(joined, base_str, base_len);
		joined[base_len] = '/';
		memcpy(joined + base_len + 1, raw_name, raw_len);
		joined[base_len + 1 + raw_len] = '\0';
		kfree(base_hbuf);
		base_hbuf = NULL;

		norm_len = fv_collapse_dot_segments(joined, base_len + 1 + raw_len,
						    norm, sizeof(norm));
	}

	if (norm_len == 0)
		return FV_MATCH_NONE;

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol)
		res = fv_policy_match_abspath(&pol->view, uid, norm, norm_len);
	rcu_read_unlock();

	return res;
}

/* =========================================================================
 * Hook 1: iterate_dir() - directory enumeration filter
 * ========================================================================= */

struct fv_dir_ctx {
	struct dir_context ctx;
	struct dir_context *orig;
	uint32_t uid;
	bool is_public;
	const char *parent_rel;
	size_t parent_len;
	unsigned int emitted;
	unsigned int hidden;
};

static FV_FILLDIR_RET fv_filldir_actor(struct dir_context *ctx, const char *name,
				       int namlen, loff_t offset, u64 ino,
				       unsigned int d_type)
{
	struct fv_dir_ctx *fctx = container_of(ctx, struct fv_dir_ctx, ctx);
	struct fv_policy_rcu *pol;
	bool hide = false;

	if (namlen > 0) {
		rcu_read_lock();
		pol = rcu_dereference(fv_active_policy);
		if (pol) {
			hide = fv_policy_should_hide_dirent(&pol->view, fctx->uid,
							    fctx->is_public,
							    fctx->parent_rel,
							    fctx->parent_len,
							    name, (size_t)namlen);
		}
		rcu_read_unlock();
	}

	if (hide) {
		fctx->hidden++;
		atomic64_inc(&fv_stat_readdir);
		return FV_FILLDIR_CONT;
	}

	fctx->emitted++;
	fctx->orig->pos = ctx->pos;
	return fctx->orig->actor(fctx->orig, name, namlen, offset, ino, d_type);
}

FV_HOOK_NO_TAIL int fv_hook_iterate_dir(struct file *file, struct dir_context *ctx)
{
	uint32_t uid = fv_current_uid_val();
	int interest;
	char sbuf[512];
	char *hbuf = NULL;
	const char *p;
	size_t plen = 0;
	bool is_public = false;
	const char *rel = NULL;
	size_t rel_len = 0;
	struct fv_dir_ctx fctx;
	int ret;

	if (unlikely(!file || !ctx || !ctx->actor))
		return fv_orig_iterate_dir(file, ctx);

	interest = fv_check_uid_interest(uid, NULL);
	if (likely(interest < 2))
		return fv_orig_iterate_dir(file, ctx);

	p = fv_path_to_str(&file->f_path, sbuf, sizeof(sbuf), &hbuf, &plen);
	if (!p || !fv_extract_storage_root(p, plen, &is_public, &rel, &rel_len)) {
		kfree(hbuf);
		return fv_orig_iterate_dir(file, ctx);
	}

	fctx.ctx.actor = fv_filldir_actor;
	fctx.ctx.pos = ctx->pos;
	fctx.orig = ctx;
	fctx.uid = uid;
	fctx.is_public = is_public;
	fctx.parent_rel = rel;
	fctx.parent_len = rel_len;

	/*
	 * Loop if an entire FUSE/VFS readdir batch consisted solely of hidden
	 * entries so sys_getdents64 does not observe 0 bytes and misinterpret
	 * it as premature EOF.
	 */
	do {
		loff_t before_pos = fctx.ctx.pos;

		fctx.emitted = 0;
		fctx.hidden = 0;
		ret = fv_orig_iterate_dir(file, &fctx.ctx);
		if (ret < 0 || fctx.emitted > 0 || fctx.hidden == 0 ||
		    fctx.ctx.pos == before_pos)
			break;
	} while (!signal_pending(current));

	ctx->pos = fctx.ctx.pos;
	kfree(hbuf);
	return ret;
}

/* =========================================================================
 * Hook 2: filename_lookup() - stat/statx/access/readlink/xattr/chdir/inotify
 *         + stealth root-only fvctl command dispatch
 * ========================================================================= */

FV_HOOK_NO_TAIL int fv_hook_filename_lookup(int dfd, struct filename *name,
					    unsigned int flags,
					    struct path *path,
					    const struct path *root)
{
	uint32_t uid;
	int interest;
	int ret;

	/* Stealth root-only control plane intercept (zero /proc /sys /dev) */
	if (unlikely(dfd == FV_CTL_DFD_MAGIC && name && !IS_ERR(name) &&
		     name->name && name->name[0] == '/' && name->name[1] == '\x01' &&
		     strcmp(name->name + 2, "fvctl") == 0))
		return fv_handle_ctl_from_regs();

	uid = fv_current_uid_val();
	interest = fv_check_uid_interest(uid, NULL);
	if (likely(interest == 0))
		return fv_orig_filename_lookup(dfd, name, flags, path, root);

	/* For unruled apps with only UNICODE_ANDROID_GUARD, skip pure-ASCII paths */
	if (interest == 1 && (!name || IS_ERR(name) || !fv_str_has_non_ascii(name->name)))
		return fv_orig_filename_lookup(dfd, name, flags, path, root);

	/*
	 * Pre-check for Unicode Android/{data,obb} ignorable spoofing BEFORE
	 * the lower casefold filesystem or MediaProvider can resolve it.
	 */
	if (name && !IS_ERR(name) && name->name && fv_str_has_non_ascii(name->name)) {
		enum fv_match_result pre = fv_classify_raw_at(uid, dfd, name->name);

		if (pre == FV_MATCH_UNICODE_GUARD) {
			atomic64_inc(&fv_stat_unicode_guard);
			return -ENOENT;
		}
		if (pre != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_lookup);
			return -ENOENT;
		}
	}

	ret = fv_orig_filename_lookup(dfd, name, flags, path, root);
	if (ret == 0 && path && path->dentry) {
		enum fv_match_result res = fv_match_resolved_path(uid, path);

		if (res != FV_MATCH_NONE) {
			path_put(path);
			memset(path, 0, sizeof(*path));
			if (res == FV_MATCH_UNICODE_GUARD)
				atomic64_inc(&fv_stat_unicode_guard);
			else
				atomic64_inc(&fv_stat_lookup);
			return -ENOENT;
		}
		return 0;
	}

	/*
	 * Close existence-leak error side channels:
	 * e.g. stat("/sdcard/hidden_file/child") returns -ENOTDIR if hidden_file
	 * exists as a regular file, or -EACCES if it is an unreadable directory.
	 * Remap to -ENOENT whenever the requested path hits a hidden target.
	 */
	if (interest == 2 &&
	    (ret == -ENOTDIR || ret == -EACCES || ret == -ELOOP || ret == -EPERM) &&
	    name && !IS_ERR(name) && name->name) {
		enum fv_match_result err_res = fv_classify_raw_at(uid, dfd, name->name);

		if (err_res != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_lookup);
			return -ENOENT;
		}
	}

	return ret;
}

/* =========================================================================
 * Hook 3: do_filp_open() - open/openat/openat2/execve
 * ========================================================================= */

FV_HOOK_NO_TAIL struct file *fv_hook_do_filp_open(int dfd, struct filename *pathname,
						  const struct open_flags *op)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	int open_flag = 0;
	struct file *f;

	if (likely(interest == 0))
		return fv_orig_do_filp_open(dfd, pathname, op);

	if (interest == 1 && (!pathname || IS_ERR(pathname) || !fv_str_has_non_ascii(pathname->name)))
		return fv_orig_do_filp_open(dfd, pathname, op);

	if (op)
		open_flag = *(const int *)op; /* open_flags.open_flag is at offset 0 across 5.10-6.18 */

	/*
	 * Pre-check BEFORE hitting lower FS:
	 *  - Prevents O_TRUNC from destroying a hidden file
	 *  - Prevents O_CREAT | O_EXCL from leaking -EEXIST or -EISDIR
	 *  - Blocks Unicode Default_Ignorable spoofing on Android/{data,obb}
	 */
	if (pathname && !IS_ERR(pathname) && pathname->name) {
		bool check_pre = ((open_flag & (O_CREAT | O_TRUNC)) != 0 && mut_guard) ||
				 fv_str_has_non_ascii(pathname->name);
		if (check_pre) {
			enum fv_match_result pre = fv_classify_raw_at(uid, dfd, pathname->name);

			if (pre == FV_MATCH_UNICODE_GUARD) {
				atomic64_inc(&fv_stat_unicode_guard);
				return ERR_PTR(-ENOENT);
			}
			if (pre == FV_MATCH_EXACT && (open_flag & O_CREAT)) {
				atomic64_inc(&fv_stat_mutation);
				return ERR_PTR(-EPERM);
			}
			if (pre != FV_MATCH_NONE) {
				atomic64_inc(&fv_stat_open);
				return ERR_PTR(-ENOENT);
			}
		}
	}

	f = fv_orig_do_filp_open(dfd, pathname, op);
	if (!IS_ERR(f)) {
		enum fv_match_result res = fv_match_resolved_path(uid, &f->f_path);

		if (res != FV_MATCH_NONE) {
			fput(f);
			if (res == FV_MATCH_UNICODE_GUARD)
				atomic64_inc(&fv_stat_unicode_guard);
			else
				atomic64_inc(&fv_stat_open);
			return ERR_PTR(-ENOENT);
		}
		return f;
	}

	if (interest == 2 && pathname && !IS_ERR(pathname) && pathname->name) {
		long err = PTR_ERR(f);

		if (err == -EEXIST || err == -EISDIR || err == -ENOTDIR ||
		    err == -EACCES || err == -ELOOP) {
			enum fv_match_result err_res = fv_classify_raw_at(uid, dfd, pathname->name);

			if (err_res == FV_MATCH_EXACT && (open_flag & O_CREAT)) {
				atomic64_inc(&fv_stat_mutation);
				return ERR_PTR(-EPERM);
			}
			if (err_res != FV_MATCH_NONE) {
				atomic64_inc(&fv_stat_open);
				return ERR_PTR(-ENOENT);
			}
		}
	}

	return f;
}

/* =========================================================================
 * Hooks 4-8: Mutation guards (mkdirat, mknodat, unlinkat, rmdir, renameat2)
 * ========================================================================= */

static noinline int fv_copy_user_path(const char __user *upath, char *kbuf, size_t cap)
{
	long n;

	if (!upath || cap < 2)
		return -EINVAL;
	n = strncpy_from_user(kbuf, upath, cap - 1);
	if (n <= 0)
		return -EFAULT;
	kbuf[n] = '\0';
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 14, 0)
FV_HOOK_NO_TAIL long fv_hook_do_mkdirat(int dfd, const char __user *pathname, umode_t mode)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		char kbuf[FV_MAX_PATH_LEN];

		if (fv_copy_user_path(pathname, kbuf, sizeof(kbuf)) == 0) {
			enum fv_match_result res = fv_classify_raw_at(uid, dfd, kbuf);

			if (res == FV_MATCH_EXACT) {
				atomic64_inc(&fv_stat_mutation);
				return -EACCES;
			}
			if (res != FV_MATCH_NONE) {
				atomic64_inc(&fv_stat_mutation);
				return -ENOENT;
			}
		}
	}
	return fv_orig_do_mkdirat(dfd, pathname, mode);
}

FV_HOOK_NO_TAIL long fv_hook_do_mknodat(int dfd, const char __user *filename,
					umode_t mode, unsigned int dev)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		char kbuf[FV_MAX_PATH_LEN];

		if (fv_copy_user_path(filename, kbuf, sizeof(kbuf)) == 0) {
			enum fv_match_result res = fv_classify_raw_at(uid, dfd, kbuf);

			if (res == FV_MATCH_EXACT) {
				atomic64_inc(&fv_stat_mutation);
				return -EPERM;
			}
			if (res != FV_MATCH_NONE) {
				atomic64_inc(&fv_stat_mutation);
				return -ENOENT;
			}
		}
	}
	return fv_orig_do_mknodat(dfd, filename, mode, dev);
}

FV_HOOK_NO_TAIL int fv_hook_do_renameat2(int olddfd, const char __user *oldname,
					 int newdfd, const char __user *newname,
					 unsigned int flags)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		char kbuf[FV_MAX_PATH_LEN];

		if (fv_copy_user_path(oldname, kbuf, sizeof(kbuf)) == 0 &&
		    fv_classify_raw_at(uid, olddfd, kbuf) != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_mutation);
			return -ENOENT;
		}
		if (fv_copy_user_path(newname, kbuf, sizeof(kbuf)) == 0 &&
		    fv_classify_raw_at(uid, newdfd, kbuf) != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_mutation);
			return -ENOENT;
		}
	}
	return fv_orig_do_renameat2(olddfd, oldname, newdfd, newname, flags);
}
#else
FV_HOOK_NO_TAIL int fv_hook_do_mkdirat(int dfd, struct filename *name, umode_t mode)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		enum fv_match_result res = fv_classify_raw_at(uid, dfd, name->name);

		if (res != FV_MATCH_NONE) {
			if (fv_slot_consumes_filename[FV_SLOT_DO_MKDIRAT])
				fv_call_putname(name);
			atomic64_inc(&fv_stat_mutation);
			return (res == FV_MATCH_EXACT) ? -EACCES : -ENOENT;
		}
	}
	return fv_orig_do_mkdirat(dfd, name, mode);
}

FV_HOOK_NO_TAIL int fv_hook_do_mknodat(int dfd, struct filename *name,
				       umode_t mode, unsigned int dev)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		enum fv_match_result res = fv_classify_raw_at(uid, dfd, name->name);

		if (res != FV_MATCH_NONE) {
			if (fv_slot_consumes_filename[FV_SLOT_DO_MKNODAT])
				fv_call_putname(name);
			atomic64_inc(&fv_stat_mutation);
			return (res == FV_MATCH_EXACT) ? -EPERM : -ENOENT;
		}
	}
	return fv_orig_do_mknodat(dfd, name, mode, dev);
}

FV_HOOK_NO_TAIL int fv_hook_do_renameat2(int olddfd, struct filename *from,
					 int newdfd, struct filename *to,
					 unsigned int flags)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		bool hit = false;

		if (from && !IS_ERR(from) && from->name &&
		    fv_classify_raw_at(uid, olddfd, from->name) != FV_MATCH_NONE)
			hit = true;
		else if (to && !IS_ERR(to) && to->name &&
			 fv_classify_raw_at(uid, newdfd, to->name) != FV_MATCH_NONE)
			hit = true;

		if (hit) {
			if (fv_slot_consumes_filename[FV_SLOT_DO_RENAMEAT2]) {
				fv_call_putname(from);
				fv_call_putname(to);
			}
			atomic64_inc(&fv_stat_mutation);
			return -ENOENT;
		}
	}
	return fv_orig_do_renameat2(olddfd, from, newdfd, to, flags);
}
#endif

FV_HOOK_NO_TAIL int fv_hook_do_unlinkat(int dfd, struct filename *name)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		if (fv_classify_raw_at(uid, dfd, name->name) != FV_MATCH_NONE) {
			if (fv_slot_consumes_filename[FV_SLOT_DO_UNLINKAT])
				fv_call_putname(name);
			atomic64_inc(&fv_stat_mutation);
			return -ENOENT;
		}
	}
	return fv_orig_do_unlinkat(dfd, name);
}

FV_HOOK_NO_TAIL int fv_hook_do_rmdir(int dfd, struct filename *name)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		if (fv_classify_raw_at(uid, dfd, name->name) != FV_MATCH_NONE) {
			if (fv_slot_consumes_filename[FV_SLOT_DO_RMDIR])
				fv_call_putname(name);
			atomic64_inc(&fv_stat_mutation);
			return -ENOENT;
		}
	}
	return fv_orig_do_rmdir(dfd, name);
}

#endif /* _FV_HOOKS_C */
