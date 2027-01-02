// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil VFS / FUSE visibility enforcement hooks.
 *
 * Covers:
 *  1. iterate_dir()      - directory enumeration (getdents64/getdents, cached & uncached FUSE)
 *  2. filename_lookup()  - stat/statx/access/readlink/xattr/chdir/inotify + cross-UID dcache filter
 *  3. do_filp_open()     - open/openat/openat2/execve (pre-check for all ruled opens + post-open d_path)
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
#include "../core/include/kshunt_abi.h"
#include "fv_ctl.h"

/* Runtime-resolved putname() for consuming VFS mutation helpers (5.10 - 6.14) */
static uintptr_t fv_putname_fn = 0;

static __nocfi noinline void fv_call_putname(struct filename *name)
{
	if (fv_putname_fn && name && !IS_ERR(name))
		((void (*)(struct filename *))fv_putname_fn)(name);
}

/* Exclusive raw hooks attached via KShunt api->raw_attach_hook() */
enum fv_raw_slot_id {
	FV_RAW_DO_SYS_OPEN = 0,
	FV_RAW_DO_SYS_OPENAT2,
	FV_RAW_DO_MKDIRAT,
	FV_RAW_DO_MKNODAT,
	FV_RAW_DO_UNLINKAT,
	FV_RAW_DO_RMDIR,
	FV_RAW_DO_RENAMEAT2,
	FV_RAW_SLOT_COUNT,
};

static bool fv_slot_consumes_filename[FV_RAW_SLOT_COUNT];

KSH_DEFINE_ORIG_STUB(fv_orig_do_sys_open);
KSH_DEFINE_ORIG_STUB(fv_orig_do_sys_openat2);
KSH_DEFINE_ORIG_STUB(fv_orig_do_mkdirat);
KSH_DEFINE_ORIG_STUB(fv_orig_do_mknodat);
KSH_DEFINE_ORIG_STUB(fv_orig_do_unlinkat);
KSH_DEFINE_ORIG_STUB(fv_orig_do_rmdir);
KSH_DEFINE_ORIG_STUB(fv_orig_do_renameat2);

extern long fv_orig_do_sys_open(int dfd, const char __user *filename,
				int flags, umode_t mode);
extern long fv_orig_do_sys_openat2(int dfd, const char __user *filename,
				   struct open_how *how);
extern int fv_orig_do_unlinkat(int dfd, struct filename *name);

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 14, 0)
extern long fv_orig_do_mkdirat(int dfd, const char __user *pathname, umode_t mode);
extern long fv_orig_do_mknodat(int dfd, const char __user *filename, umode_t mode, unsigned int dev);
extern long fv_orig_do_rmdir(int dfd, const char __user *pathname);
extern int fv_orig_do_renameat2(int olddfd, const char __user *oldname,
				int newdfd, const char __user *newname, unsigned int flags);
#else
extern int fv_orig_do_mkdirat(int dfd, struct filename *name, umode_t mode);
extern int fv_orig_do_mknodat(int dfd, struct filename *name, umode_t mode, unsigned int dev);
extern int fv_orig_do_rmdir(int dfd, struct filename *name);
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

/*
 * Effective caller UID with pure-kernel isolatedProcess (90000..99999) host
 * attribution via KShunt Hub. Closes host->isolated dirfd bypasses cleanly.
 */
static inline uint32_t fv_current_uid_val(void)
{
	uint32_t uid = from_kuid_munged(&init_user_ns, current_uid());
	uint32_t appid = uid % FV_AID_USER_OFFSET;

	if (unlikely(appid >= 90000U && appid <= 99999U && fv_ksh_api)) {
		u32 user_id = uid / FV_AID_USER_OFFSET;
		s32 host_appid = ksh_api_iso_query_host_appid(fv_ksh_api, uid, &user_id);

		if (host_appid >= (s32)FV_AID_APP_START && host_appid <= 19999)
			return user_id * FV_AID_USER_OFFSET + (uint32_t)host_appid;
	}
	return uid;
}

/*
 * Fast lockless check:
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
 * Heap-backed d_path() helper to keep ARM64 kernel stack frames minimal.
 * Caller must kfree(*buf_out) if non-NULL.
 */
static noinline const char *fv_path_to_str_alloc(const struct path *path,
						 char **buf_out, size_t *len_out)
{
	char *buf;
	char *p;

	*buf_out = NULL;
	*len_out = 0;

	buf = kmalloc(512, GFP_KERNEL);
	if (!buf)
		return NULL;

	p = d_path(path, buf, 512);
	if (!IS_ERR(p)) {
		*buf_out = buf;
		*len_out = (size_t)((buf + 511) - p);
		return p;
	}
	kfree(buf);

	if (PTR_ERR(p) == -ENAMETOOLONG) {
		buf = kmalloc(PATH_MAX, GFP_KERNEL);
		if (!buf)
			return NULL;
		p = d_path(path, buf, PATH_MAX);
		if (!IS_ERR(p)) {
			*buf_out = buf;
			*len_out = (size_t)((buf + PATH_MAX - 1) - p);
			return p;
		}
		kfree(buf);
	}
	return NULL;
}

static noinline enum fv_match_result fv_match_abspath_rcu(uint32_t uid,
							  const char *abs_path,
							  size_t abs_len)
{
	struct fv_policy_rcu *pol;
	enum fv_match_result res = FV_MATCH_NONE;

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol)
		res = fv_policy_match_abspath(&pol->view, uid, abs_path, abs_len);
	rcu_read_unlock();
	return res;
}

static noinline enum fv_match_result fv_match_resolved_path(uint32_t uid,
							    const struct path *path)
{
	char *buf = NULL;
	const char *p;
	size_t plen = 0;
	enum fv_match_result res;

	p = fv_path_to_str_alloc(path, &buf, &plen);
	if (!p || plen == 0)
		return FV_MATCH_NONE;

	res = fv_match_abspath_rcu(uid, p, plen);
	kfree(buf);
	return res;
}

static noinline size_t fv_collapse_dot_segments(const char *in, size_t in_len,
						char *dst, size_t cap)
{
	size_t i = 0;
	size_t out = 0;
	bool is_abs;

	if (!in || cap < 2)
		return 0;

	is_abs = (in_len > 0 && in[0] == '/');
	if (is_abs) {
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
			if (is_abs) {
				if (out > 1) {
					if (dst[out - 1] == '/')
						out--;
					while (out > 1 && dst[out - 1] != '/')
						out--;
				}
				continue;
			}
			if (out > 0) {
				size_t seg = out;

				if (dst[seg - 1] == '/')
					seg--;
				while (seg > 0 && dst[seg - 1] != '/')
					seg--;
				if (!(out - seg == 2 && dst[seg] == '.' && dst[seg + 1] == '.')) {
					out = (seg > 0) ? (seg - 1) : 0;
					continue;
				}
			}
			if (out > 0 && dst[out - 1] != '/') {
				if (out + 1 >= cap)
					return 0;
				dst[out++] = '/';
			}
			if (out + 2 >= cap)
				return 0;
			dst[out++] = '.';
			dst[out++] = '.';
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
 * Heap scratch for slow-path classification (2 x PATH_MAX = 8KB):
 * accepts full Linux PATH_MAX (4096B) paths so padding with ///, /./,
 * or hundreds of zero-width characters can never truncate or bypass matching.
 */
struct fv_classify_scratch {
	char buf[PATH_MAX];
	char norm[PATH_MAX];
};

/*
 * Resolve a raw (dfd, raw_name) path BEFORE modifying the filesystem
 * (or on error-remap) and classify whether it targets a hidden entry.
 *
 * Defends against arbitrary parent symlinks (e.g. ln -s /sdcard /data/.../s):
 *  1. Fast path: if string-normalized path already starts with an Android
 *     storage root, match directly without extra VFS lookups.
 *  2. Symlink resolution fallback: resolve the real parent prefix via
 *     kern_path(prefix, LOOKUP_FOLLOW, &p) (never hooked -> zero recursion).
 *     - If raw path contains non-ASCII bytes (potential zero-width spoof),
 *       anchor at the slash immediately preceding the first non-ASCII component
 *       so the raw tail with zero-width characters is preserved verbatim!
 *     - Otherwise walk up up to 6 parent levels until an existing ancestor
 *       resolves, then join real_prefix + raw_tail and classify!
 */
static u64 fv_shadow_hash64(u64 salt, uint32_t uid, const char *s, size_t len)
{
	u64 h = 14695981039346656037ULL ^ salt ^ ((u64)uid * 0x9e3779b97f4a7c15ULL);
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (uint8_t)s[i];
		h *= 1099511628211ULL;
	}
	h ^= h >> 30;
	h *= 0xbf58476d1ce4e5b9ULL;
	h ^= h >> 27;
	h *= 0x94d049bb133111ebULL;
	h ^= h >> 31;
	return h;
}

/*
 * Perform one read-only FUSE lookup for a per-boot deterministic nonexistent
 * sibling name on the same storage volume before returning -ENOENT.
 *
 * Aligns both cold FUSE_LOOKUP latency distributions and optional negative
 * dentry cache behavior with genuinely nonexistent paths, without touching
 * or opening the real hidden target (zero atime / inotify / FUSE_OPEN side
 * effects, and kern_path is excluded from hook recursion).
 */
static noinline void fv_maybe_shadow_lookup(uint32_t uid, const char *abs_path,
					    size_t abs_len,
					    enum fv_match_result res)
{
	static const char hex[] = "0123456789abcdef";
	struct fv_policy_rcu *pol;
	bool enabled = false;
	bool is_pub = false;
	const char *rel = NULL;
	size_t rel_len = 0;
	size_t prefix_len;
	u64 h;
	char *fake;
	struct path dummy;
	int k;

	if (!abs_path || abs_len == 0)
		return;

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol && pol->view.hdr &&
	    (pol->view.hdr->flags & FV_FLAG_TIMING_MASK))
		enabled = true;
	rcu_read_unlock();

	if (!enabled)
		return;

	if (!fv_extract_storage_root(abs_path, abs_len, &is_pub, &rel, &rel_len))
		return;

	prefix_len = (size_t)(rel - abs_path);
	while (prefix_len > 1 && abs_path[prefix_len - 1] == '/')
		prefix_len--;

	/* For exact nested hidden targets (e.g. Download/private), place the
	 * nonexistent sibling under the visible parent (Download/<hex>). */
	if (res == FV_MATCH_EXACT && rel_len > 0) {
		const char *last_slash = NULL;
		size_t i;

		for (i = 0; i < rel_len; i++) {
			if (rel[i] == '/')
				last_slash = rel + i;
		}
		if (last_slash && last_slash > rel)
			prefix_len = (size_t)(last_slash - abs_path);
	}

	if (prefix_len == 0 || prefix_len + 20 >= PATH_MAX)
		return;

	fake = kmalloc(prefix_len + 20, GFP_KERNEL);
	if (!fake)
		return;

	h = fv_shadow_hash64(READ_ONCE(fv_boot_salt), uid, abs_path, abs_len);
	memcpy(fake, abs_path, prefix_len);
	fake[prefix_len] = '/';
	for (k = 0; k < 16; k++)
		fake[prefix_len + 1 + k] = hex[(h >> ((15 - k) * 4)) & 0xfU];
	fake[prefix_len + 17] = '\0';

	if (kern_path(fake, 0, &dummy) == 0)
		path_put(&dummy);
	kfree(fake);
}

static noinline enum fv_match_result fv_classify_raw_at_opts(uint32_t uid, int dfd,
							     const char *raw_name,
							     bool follow_final,
							     bool shadow_on_enoent)
{
	struct fv_classify_scratch *sc;
	size_t raw_len, norm_len;
	enum fv_match_result res = FV_MATCH_NONE;
	bool is_pub = false;
	const char *rel = NULL;
	size_t rel_len = 0;

	if (!raw_name || raw_name[0] == '\0')
		return FV_MATCH_NONE;

	raw_len = strnlen(raw_name, PATH_MAX);
	if (raw_len == 0 || raw_len >= PATH_MAX)
		return FV_MATCH_NONE;

	sc = kmalloc(sizeof(*sc), GFP_KERNEL);
	if (!sc)
		return FV_MATCH_NONE;

	if (raw_name[0] == '/') {
		norm_len = fv_collapse_dot_segments(raw_name, raw_len, sc->norm, sizeof(sc->norm));
	} else {
		char *base_buf = NULL;
		const char *base_str = NULL;
		size_t base_len = 0;

		if (dfd == AT_FDCWD) {
			struct path pwd;

			get_fs_pwd(current->fs, &pwd);
			base_str = fv_path_to_str_alloc(&pwd, &base_buf, &base_len);
			path_put(&pwd);
		} else if (dfd >= 0) {
			struct file *df = fget(dfd);

			if (df) {
				base_str = fv_path_to_str_alloc(&df->f_path, &base_buf, &base_len);
				fput(df);
			}
		}

		if (!base_str || base_len == 0 || base_len + 2 >= sizeof(sc->buf)) {
			kfree(base_buf);
			kfree(sc);
			return FV_MATCH_NONE;
		}

		/*
		 * Pre-collapse redundant /// and /./ segments in raw_name (preserving
		 * leading "..") before joining with base_str, so near-PATH_MAX relative
		 * paths like chdir("/sdcard") + "././...4080B.../MT2" never overflow.
		 */
		{
			size_t rel_norm_len = fv_collapse_dot_segments(raw_name, raw_len,
								       sc->norm, sizeof(sc->norm));

			if (rel_norm_len == 0) {
				norm_len = fv_collapse_dot_segments(base_str, base_len,
								    sc->norm, sizeof(sc->norm));
				kfree(base_buf);
			} else {
				if (base_len + 1 + rel_norm_len >= sizeof(sc->buf)) {
					if (rel_norm_len >= 2 &&
					    sc->norm[0] == '.' && sc->norm[1] == '.') {
						kfree(base_buf);
						kfree(sc);
						return FV_MATCH_NONE;
					}
					rel_norm_len = sizeof(sc->buf) - base_len - 2;
				}
				memcpy(sc->buf, base_str, base_len);
				sc->buf[base_len] = '/';
				memcpy(sc->buf + base_len + 1, sc->norm, rel_norm_len);
				sc->buf[base_len + 1 + rel_norm_len] = '\0';
				kfree(base_buf);

				norm_len = fv_collapse_dot_segments(sc->buf,
								    base_len + 1 + rel_norm_len,
								    sc->norm, sizeof(sc->norm));
			}
		}
	}

	if (norm_len == 0) {
		kfree(sc);
		return FV_MATCH_NONE;
	}

	/* Fast path: path already directly targets a storage root */
	if (fv_extract_storage_root(sc->norm, norm_len, &is_pub, &rel, &rel_len)) {
		res = fv_match_abspath_rcu(uid, sc->norm, norm_len);
		if (res != FV_MATCH_NONE && shadow_on_enoent)
			fv_maybe_shadow_lookup(uid, sc->norm, norm_len, res);
		kfree(sc);
		return res;
	}

	/*
	 * Slow path: path does not lexically start with a storage root, so it may
	 * traverse an app-created symlink (e.g. /data/data/<pkg>/cache/s -> /sdcard).
	 * Resolve the parent prefix through real VFS (kern_path with LOOKUP_FOLLOW)
	 * while preserving the untouched raw tail (including any zero-width bytes).
	 */
	{
		size_t cut = norm_len;
		size_t i;
		unsigned int depth;

		/* If a Default_Ignorable code point exists, cut before its component so
		 * parent symlinks (including under valid UTF-8/CJK dirs) still resolve
		 * while the raw ignorable tail is preserved verbatim. */
		for (i = 0; i < norm_len; ) {
			if ((uint8_t)sc->norm[i] < 0x80U) {
				i++;
				continue;
			}
			{
				uint32_t cp = 0;
				size_t w = 0;

				if (fv_decode_utf8_cp((const uint8_t *)sc->norm, norm_len, i, &cp, &w)) {
					if (fv_is_default_ignorable_cp(cp)) {
						cut = i;
						break;
					}
					i += w;
				} else {
					i++;
				}
			}
		}
		while (cut > 0 && sc->norm[cut - 1] != '/')
			cut--;
		if (cut > 0 && sc->norm[cut - 1] == '/')
			cut--;

		for (depth = 0; depth < 6 && cut > 1; depth++) {
			struct path p;

			if (cut >= sizeof(sc->buf))
				break;
			memcpy(sc->buf, sc->norm, cut);
			sc->buf[cut] = '\0';

			if (kern_path(sc->buf, LOOKUP_FOLLOW, &p) == 0) {
				char *real_buf = NULL;
				const char *real_p;
				size_t real_len = 0;

				real_p = fv_path_to_str_alloc(&p, &real_buf, &real_len);
				path_put(&p);
				if (real_p && real_len > 0) {
					const char *tail = sc->norm + cut;
					size_t tail_len = norm_len - cut;

					if (real_len + tail_len < sizeof(sc->buf)) {
						memcpy(sc->buf, real_p, real_len);
						memcpy(sc->buf + real_len, tail, tail_len);
						sc->buf[real_len + tail_len] = '\0';
						res = fv_match_abspath_rcu(uid, sc->buf,
									   real_len + tail_len);
						if (res != FV_MATCH_NONE && shadow_on_enoent)
							fv_maybe_shadow_lookup(uid, sc->buf,
									       real_len + tail_len,
									       res);
					}
					kfree(real_buf);
				}
				break;
			}

			/* Step up one parent component */
			while (cut > 0 && sc->norm[cut - 1] != '/')
				cut--;
			if (cut > 0 && sc->norm[cut - 1] == '/')
				cut--;
		}
	}

	if (res == FV_MATCH_NONE && follow_final) {
		struct path p;

		if (kern_path(sc->norm, LOOKUP_FOLLOW, &p) == 0) {
			char *real_buf = NULL;
			const char *real_p;
			size_t real_len = 0;

			real_p = fv_path_to_str_alloc(&p, &real_buf, &real_len);
			path_put(&p);
			if (real_p && real_len > 0) {
				res = fv_match_abspath_rcu(uid, real_p, real_len);
				if (res != FV_MATCH_NONE && shadow_on_enoent)
					fv_maybe_shadow_lookup(uid, real_p, real_len, res);
			}
			kfree(real_buf);
		}
	}

	kfree(sc);
	return res;
}

static inline enum fv_match_result fv_classify_raw_at(uint32_t uid, int dfd,
						      const char *raw_name)
{
	return fv_classify_raw_at_opts(uid, dfd, raw_name, false, false);
}

static inline enum fv_match_result fv_classify_raw_at_masked(uint32_t uid, int dfd,
							     const char *raw_name)
{
	return fv_classify_raw_at_opts(uid, dfd, raw_name, false, true);
}

/*
 * Per-slot per-CPU in-flight hook counters (zero cache-line bouncing on hot VFS
 * paths, and zero cross-slot livelock when KShunt detaches exclusive raw hooks
 * sequentially). Allocated in fuseveil_init() and freed only after all raw hooks
 * have completed 4-stage drain in fuseveil_exit().
 */
static long __percpu *fv_raw_inflight[FV_RAW_SLOT_COUNT];

static __always_inline void fv_inflight_enter(enum fv_raw_slot_id slot)
{
	this_cpu_inc(*fv_raw_inflight[slot]);
	barrier();
}

static __always_inline void fv_inflight_exit(enum fv_raw_slot_id slot)
{
	barrier();
	this_cpu_dec(*fv_raw_inflight[slot]);
}

/* =========================================================================
 * Shared VFS Chain Hook 1: iterate_dir() via KShunt Hub
 * ========================================================================= */

struct fv_dir_iter_priv {
	uint32_t uid;
	bool is_public;
	char *pbuf;
	const char *parent_rel;
	size_t parent_len;
};

static bool fv_vfs_dir_begin(struct ksh_dir_iter_ctx *ctx)
{
	uint32_t uid;
	char *pbuf = NULL;
	const char *p;
	size_t plen = 0;
	bool is_public = false;
	const char *rel = NULL;
	size_t rel_len = 0;
	struct fv_dir_iter_priv *priv;

	if (unlikely(!ctx || !ctx->file))
		return false;

	uid = fv_current_uid_val();
	if (likely(fv_check_uid_interest(uid, NULL) < 2))
		return false;

	p = fv_path_to_str_alloc(&ctx->file->f_path, &pbuf, &plen);
	if (!p || !fv_extract_storage_root(p, plen, &is_public, &rel, &rel_len)) {
		kfree(pbuf);
		return false;
	}

	priv = kmalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv) {
		kfree(pbuf);
		return false;
	}
	priv->uid = uid;
	priv->is_public = is_public;
	priv->pbuf = pbuf;
	priv->parent_rel = rel;
	priv->parent_len = rel_len;
	ctx->priv = priv;
	return true;
}

static bool fv_vfs_dirent_hide(const struct ksh_dirent_ctx *ctx)
{
	const struct fv_dir_iter_priv *priv = ctx ? ctx->priv : NULL;
	struct fv_policy_rcu *pol;
	bool hide = false;

	if (!priv || !ctx->name || ctx->namlen <= 0)
		return false;

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol) {
		hide = fv_policy_should_hide_dirent(&pol->view, priv->uid,
						    priv->is_public,
						    priv->parent_rel,
						    priv->parent_len,
						    ctx->name, (size_t)ctx->namlen);
	}
	rcu_read_unlock();

	if (hide) {
		atomic64_inc(&fv_stat_readdir);
		return true;
	}
	return false;
}

static void fv_vfs_dir_end(struct ksh_dir_iter_ctx *ctx)
{
	struct fv_dir_iter_priv *priv = ctx ? ctx->priv : NULL;

	if (priv) {
		kfree(priv->pbuf);
		kfree(priv);
		ctx->priv = NULL;
	}
}

static noinline int fv_copy_user_path(const char __user *upath, char *kbuf, size_t cap)
{
	long n;

	if (!upath || cap < 2)
		return -EINVAL;
	n = ksh_strncpy_from_user_nofault(kbuf, upath, (long)cap);
	if (n <= 0)
		return -EFAULT;
	if (n >= (long)cap)
		return -ENAMETOOLONG;
	kbuf[n] = '\0';
	return 0;
}

static inline bool fv_buf_has_ignorable(const char *s, size_t len)
{
	size_t i = 0;

	while (i < len) {
		if ((uint8_t)s[i] < 0x80U) {
			i++;
			continue;
		}
		{
			uint32_t cp = 0;
			size_t w = 0;

			if (fv_decode_utf8_cp((const uint8_t *)s, len, i, &cp, &w)) {
				if (fv_is_default_ignorable_cp(cp))
					return true;
				i += w;
			} else {
				i++;
			}
		}
	}
	return false;
}

static inline bool fv_is_truncate_syscall(void)
{
	struct pt_regs *regs = task_pt_regs(current);

	if (!regs || !user_mode(regs))
		return false;
#ifdef CONFIG_COMPAT
	if (is_compat_task())
		return regs->syscallno == 92 || regs->syscallno == 193;
#endif
	return regs->syscallno == 45;
}

static noinline bool fv_user_path_maybe_non_ascii(const char __user *upath)
{
	char tmp[128];
	long n;

	if (!upath)
		return false;
	n = ksh_strncpy_from_user_nofault(tmp, upath, (long)(sizeof(tmp) - 1));
	if (n <= 0)
		return false;
	tmp[n] = '\0';
	if (fv_buf_has_ignorable(tmp, (size_t)n))
		return true;
	/*
	 * For strings truncated at 127B, only escalate to a full PATH_MAX read
	 * if the prefix actually looks like a path (contains '/'), avoiding
	 * redundant reads on long random/binary probe buffers.
	 */
	return n >= (long)(sizeof(tmp) - 1) && memchr(tmp, '/', (size_t)n) != NULL;
}

/* =========================================================================
 * Shared VFS Chain Hook 1b: user_path_at_empty() (<6.11) / user_path_at() (>=6.11)
 *          via KShunt Hub v1.1.0+ (priority=10)
 *          Primary user-space path lookup entry (stat/fstatat/access/readlink/
 *          xattr/chdir/chmod/utimensat/statfs/inotify + fvctl dispatch)
 *          (T7: NEVER call path_put() in user_path_post; Hub releases path once)
 *          Keeps ctx->priv == NULL across orig_fn for KShunt v2.0.0 split drain.
 * ========================================================================= */

static int fv_vfs_user_path_pre(struct ksh_user_path_ctx *ctx)
{
	uint32_t uid;
	int interest;
	char *kbuf = NULL;

	/* Stealth root-only control plane intercept (nofault to preserve mincore == 0) */
	if (unlikely(ctx->dfd == FV_CTL_DFD_MAGIC && ctx->upath &&
		     uid_eq(current_euid(), GLOBAL_ROOT_UID))) {
		char magic[12];
		long n = ksh_strncpy_from_user_nofault(magic, ctx->upath,
						       (long)(sizeof(magic) - 1));

		if (n == (long)FV_CTL_MAGIC_PATH_LEN &&
		    memcmp(magic, FV_CTL_MAGIC_PATH, FV_CTL_MAGIC_PATH_LEN) == 0) {
			ctx->override_err = fv_handle_ctl_from_regs();
			return KSH_ACT_BLOCK;
		}
	}

	uid = fv_current_uid_val();
	interest = fv_check_uid_interest(uid, NULL);
	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	/* Unruled apps (UNICODE_ANDROID_GUARD only) never need pre-read on truncate(45) */
	if (interest == 1 && (fv_is_truncate_syscall() ||
			      !fv_user_path_maybe_non_ascii(ctx->upath)))
		return KSH_ACT_CONTINUE;

	if (ctx->upath) {
		kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
		if (kbuf && fv_copy_user_path(ctx->upath, kbuf, PATH_MAX) != 0) {
			kfree(kbuf);
			kbuf = NULL;
		}
	}

	if (interest == 1 && (!kbuf || !fv_buf_has_ignorable(kbuf, strlen(kbuf)))) {
		kfree(kbuf);
		return KSH_ACT_CONTINUE;
	}

	if (kbuf && (interest == 2 || fv_buf_has_ignorable(kbuf, strlen(kbuf)))) {
		enum fv_match_result pre = fv_classify_raw_at_masked(uid, ctx->dfd, kbuf);

		if (pre == FV_MATCH_UNICODE_GUARD) {
			kfree(kbuf);
			atomic64_inc(&fv_stat_unicode_guard);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		if (pre != FV_MATCH_NONE) {
			kfree(kbuf);
			atomic64_inc(&fv_stat_lookup);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
	}

	kfree(kbuf);
	return KSH_ACT_CONTINUE;
}

static int fv_vfs_user_path_post(struct ksh_user_path_ctx *ctx)
{
	uint32_t uid = fv_current_uid_val();
	int interest = fv_check_uid_interest(uid, NULL);

	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	if (ctx->orig_ret == 0 && ctx->path && ctx->path->dentry) {
		enum fv_match_result res = fv_match_resolved_path(uid, ctx->path);

		if (res != FV_MATCH_NONE) {
			if (res == FV_MATCH_UNICODE_GUARD)
				atomic64_inc(&fv_stat_unicode_guard);
			else
				atomic64_inc(&fv_stat_lookup);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		return KSH_ACT_CONTINUE;
	}

	if (interest == 2 && ctx->upath &&
	    (ctx->orig_ret == -ENOTDIR || ctx->orig_ret == -EACCES ||
	     ctx->orig_ret == -ELOOP || ctx->orig_ret == -EPERM)) {
		char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

		if (kbuf) {
			if (fv_copy_user_path(ctx->upath, kbuf, PATH_MAX) == 0 &&
			    fv_classify_raw_at(uid, ctx->dfd, kbuf) != FV_MATCH_NONE) {
				kfree(kbuf);
				atomic64_inc(&fv_stat_lookup);
				ctx->override_err = -ENOENT;
				return KSH_ACT_BLOCK;
			}
			kfree(kbuf);
		}
	}

	return KSH_ACT_CONTINUE;
}

/* =========================================================================
 * Shared VFS Chain Hook 2: filename_lookup() via KShunt Hub
 *   + stealth root-only fvctl command dispatch
 *   (T7: NEVER call path_put() in lookup_post; Hub releases path once on BLOCK)
 * ========================================================================= */

static int fv_vfs_lookup_pre(struct ksh_lookup_ctx *ctx)
{
	uint32_t uid;
	int interest;

	if (unlikely(ctx->dfd == FV_CTL_DFD_MAGIC && ctx->name && !IS_ERR(ctx->name) &&
		     ctx->name->name && strcmp(ctx->name->name, FV_CTL_MAGIC_PATH) == 0)) {
		ctx->override_err = fv_handle_ctl_from_regs();
		return KSH_ACT_BLOCK;
	}

	uid = fv_current_uid_val();
	interest = fv_check_uid_interest(uid, NULL);
	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	if (interest == 1 && (!ctx->name || IS_ERR(ctx->name) ||
			      !fv_str_has_non_ascii(ctx->name->name)))
		return KSH_ACT_CONTINUE;

	if (ctx->name && !IS_ERR(ctx->name) && ctx->name->name &&
	    (interest == 2 || fv_str_has_non_ascii(ctx->name->name))) {
		enum fv_match_result pre = fv_classify_raw_at_masked(uid, ctx->dfd, ctx->name->name);

		if (pre == FV_MATCH_UNICODE_GUARD) {
			atomic64_inc(&fv_stat_unicode_guard);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		if (pre != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_lookup);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
	}

	return KSH_ACT_CONTINUE;
}

static int fv_vfs_lookup_post(struct ksh_lookup_ctx *ctx)
{
	uint32_t uid = fv_current_uid_val();
	int interest = fv_check_uid_interest(uid, NULL);

	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	if (ctx->orig_ret == 0 && ctx->path && ctx->path->dentry) {
		enum fv_match_result res = fv_match_resolved_path(uid, ctx->path);

		if (res != FV_MATCH_NONE) {
			if (res == FV_MATCH_UNICODE_GUARD)
				atomic64_inc(&fv_stat_unicode_guard);
			else
				atomic64_inc(&fv_stat_lookup);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		return KSH_ACT_CONTINUE;
	}

	if (interest == 2 &&
	    (ctx->orig_ret == -ENOTDIR || ctx->orig_ret == -EACCES ||
	     ctx->orig_ret == -ELOOP || ctx->orig_ret == -EPERM) &&
	    ctx->name && !IS_ERR(ctx->name) && ctx->name->name) {
		enum fv_match_result err_res = fv_classify_raw_at(uid, ctx->dfd, ctx->name->name);

		if (err_res != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_lookup);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
	}

	return KSH_ACT_CONTINUE;
}

/* =========================================================================
 * Hook 3a/3b: do_sys_open() & do_sys_openat2() - userspace open/openat/openat2
 *             Catches open paths even when ThinLTO/PGO inlines do_sys_openat2()
 *             and/or do_filp_open().
 * ========================================================================= */

static noinline long fv_open_user_precheck(uint32_t uid, int interest, bool mut_guard,
					   int dfd, const char __user *filename,
					   int open_flag, char **kbuf_out)
{
	char *kbuf = NULL;

	if (kbuf_out)
		*kbuf_out = NULL;
	if (!filename)
		return 0;

	kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!kbuf)
		return 0;
	if (fv_copy_user_path(filename, kbuf, PATH_MAX) != 0) {
		kfree(kbuf);
		return 0;
	}

	if (interest == 1 && !fv_buf_has_ignorable(kbuf, strlen(kbuf))) {
		kfree(kbuf);
		return 0;
	}

	{
		bool follow_leaf = (interest == 2) && !(open_flag & O_NOFOLLOW);
		bool shadow = !(open_flag & O_CREAT);
		enum fv_match_result pre = fv_classify_raw_at_opts(uid, dfd, kbuf,
								   follow_leaf, shadow);

		if (pre == FV_MATCH_UNICODE_GUARD) {
			kfree(kbuf);
			atomic64_inc(&fv_stat_unicode_guard);
			return -ENOENT;
		}
		if (pre == FV_MATCH_EXACT && (open_flag & O_CREAT) && mut_guard) {
			kfree(kbuf);
			atomic64_inc(&fv_stat_mutation);
			return -EPERM;
		}
		if (pre != FV_MATCH_NONE) {
			kfree(kbuf);
			atomic64_inc(&fv_stat_open);
			return -ENOENT;
		}
	}

	if (kbuf_out)
		*kbuf_out = kbuf;
	else
		kfree(kbuf);
	return 0;
}

static noinline long fv_open_user_post_err(uint32_t uid, int interest, bool mut_guard,
					   int dfd, const char *kbuf, int open_flag,
					   long ret)
{
	if (ret < 0 && interest == 2 && kbuf &&
	    (ret == -EEXIST || ret == -EISDIR || ret == -ENOTDIR ||
	     ret == -EACCES || ret == -ELOOP)) {
		enum fv_match_result err_res = fv_classify_raw_at(uid, dfd, kbuf);

		if (err_res == FV_MATCH_EXACT && (open_flag & O_CREAT) && mut_guard) {
			atomic64_inc(&fv_stat_mutation);
			return -EPERM;
		}
		if (err_res != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_open);
			return -ENOENT;
		}
	}
	return ret;
}

static long fv_hook_do_sys_open_impl(int dfd, const char __user *filename,
				     int flags, umode_t mode)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	char *kbuf = NULL;
	long ret;

	if (likely(interest == 0))
		return fv_orig_do_sys_open(dfd, filename, flags, mode);

	if (interest == 1 && !fv_user_path_maybe_non_ascii(filename))
		return fv_orig_do_sys_open(dfd, filename, flags, mode);

	ret = fv_open_user_precheck(uid, interest, mut_guard, dfd, filename, flags, &kbuf);
	if (ret < 0)
		return ret;

	ret = fv_orig_do_sys_open(dfd, filename, flags, mode);
	ret = fv_open_user_post_err(uid, interest, mut_guard, dfd, kbuf, flags, ret);
	kfree(kbuf);
	return ret;
}

FV_HOOK_NO_TAIL long fv_hook_do_sys_open(int dfd, const char __user *filename,
					 int flags, umode_t mode)
{
	long ret;

	fv_inflight_enter(FV_RAW_DO_SYS_OPEN);
	ret = fv_hook_do_sys_open_impl(dfd, filename, flags, mode);
	fv_inflight_exit(FV_RAW_DO_SYS_OPEN);
	return ret;
}

static long fv_hook_do_sys_openat2_impl(int dfd, const char __user *filename,
					struct open_how *how)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	int open_flag = how ? (int)how->flags : 0;
	char *kbuf = NULL;
	long ret;

	if (likely(interest == 0))
		return fv_orig_do_sys_openat2(dfd, filename, how);

	if (interest == 1 && !fv_user_path_maybe_non_ascii(filename))
		return fv_orig_do_sys_openat2(dfd, filename, how);

	ret = fv_open_user_precheck(uid, interest, mut_guard, dfd, filename, open_flag, &kbuf);
	if (ret < 0)
		return ret;

	ret = fv_orig_do_sys_openat2(dfd, filename, how);
	ret = fv_open_user_post_err(uid, interest, mut_guard, dfd, kbuf, open_flag, ret);
	kfree(kbuf);
	return ret;
}

FV_HOOK_NO_TAIL long fv_hook_do_sys_openat2(int dfd, const char __user *filename,
					    struct open_how *how)
{
	long ret;

	fv_inflight_enter(FV_RAW_DO_SYS_OPENAT2);
	ret = fv_hook_do_sys_openat2_impl(dfd, filename, how);
	fv_inflight_exit(FV_RAW_DO_SYS_OPENAT2);
	return ret;
}

/*
 * KShunt v2.0.0 (ABI v4+) generic dynamic symbol chain callbacks for
 * do_sys_open() and do_sys_openat2() (priority = 10).
 * Always keep f->priv == NULL across orig_fn so blocking opens (port-bridge /
 * fifo_open) never pin leaf inflight during rmmod.
 */
enum fv_chain_slot_id {
	FV_CHAIN_DO_SYS_OPEN = 0,
	FV_CHAIN_DO_SYS_OPENAT2,
	FV_CHAIN_SLOT_COUNT,
};

static void fv_chain_open_pre_common(struct ksh_fargs *f, int open_flag)
{
	int dfd = (int)(s32)f->args[0];
	const char __user *filename = (const char __user *)(uintptr_t)f->args[1];
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	long pre;

	if (likely(interest == 0))
		return;

	if (interest == 1 && !fv_user_path_maybe_non_ascii(filename))
		return;

	pre = fv_open_user_precheck(uid, interest, mut_guard, dfd, filename,
				    open_flag, NULL);
	if (pre < 0) {
		f->ret = (u64)pre;
		f->skip_orig = 1;
		f->stop_chain = 1;
	}
}

static void fv_chain_open_post_common(struct ksh_fargs *f, int open_flag)
{
	long ret = (long)f->ret;
	int dfd;
	const char __user *filename;
	uint32_t uid;
	bool mut_guard = false;
	int interest;
	char *kbuf;
	long mapped;

	/* Never override a valid opened fd (>= 0) or non-oracle error codes */
	if (ret >= 0 || (ret != -EEXIST && ret != -EISDIR && ret != -ENOTDIR &&
			 ret != -EACCES && ret != -ELOOP))
		return;

	uid = fv_current_uid_val();
	interest = fv_check_uid_interest(uid, &mut_guard);
	if (interest != 2)
		return;

	dfd = (int)(s32)f->args[0];
	filename = (const char __user *)(uintptr_t)f->args[1];
	if (!filename)
		return;

	kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!kbuf)
		return;
	if (fv_copy_user_path(filename, kbuf, PATH_MAX) != 0) {
		kfree(kbuf);
		return;
	}

	mapped = fv_open_user_post_err(uid, interest, mut_guard, dfd, kbuf,
				       open_flag, ret);
	kfree(kbuf);
	if (mapped != ret) {
		f->ret = (u64)mapped;
		f->stop_chain = 1;
	}
}

static void fv_chain_do_sys_open_pre(struct ksh_fargs *f)
{
	fv_chain_open_pre_common(f, (int)(s32)f->args[2]);
}

static void fv_chain_do_sys_open_post(struct ksh_fargs *f)
{
	fv_chain_open_post_common(f, (int)(s32)f->args[2]);
}

static void fv_chain_do_sys_openat2_pre(struct ksh_fargs *f)
{
	const struct open_how *how = (const struct open_how *)(uintptr_t)f->args[2];

	fv_chain_open_pre_common(f, how ? (int)how->flags : 0);
}

static void fv_chain_do_sys_openat2_post(struct ksh_fargs *f)
{
	const struct open_how *how = (const struct open_how *)(uintptr_t)f->args[2];

	fv_chain_open_post_common(f, how ? (int)how->flags : 0);
}

static const struct ksh_chain_ops fv_chain_open_ops[FV_CHAIN_SLOT_COUNT] = {
	[FV_CHAIN_DO_SYS_OPEN] = {
		.plugin_name = "fuseveil",
		.sym_names = { "do_sys_open", NULL },
		.priority = 10,
		.flags = 0,
		.pre = fv_chain_do_sys_open_pre,
		.post = fv_chain_do_sys_open_post,
		.cleanup = NULL,
	},
	[FV_CHAIN_DO_SYS_OPENAT2] = {
		.plugin_name = "fuseveil",
		.sym_names = { "do_sys_openat2", NULL },
		.priority = 10,
		.flags = 0,
		.pre = fv_chain_do_sys_openat2_pre,
		.post = fv_chain_do_sys_openat2_post,
		.cleanup = NULL,
	},
};

/* =========================================================================
 * Shared VFS Chain Hook 3c: do_filp_open() via KShunt Hub
 *   (T7: NEVER call fput() in filp_open_post; Hub releases file once on BLOCK)
 * ========================================================================= */

static int fv_vfs_filp_open_pre(struct ksh_filp_open_ctx *ctx)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	int open_flag = 0;

	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	if (interest == 1 && (!ctx->pathname || IS_ERR(ctx->pathname) ||
			      !fv_str_has_non_ascii(ctx->pathname->name)))
		return KSH_ACT_CONTINUE;

	if (ctx->op)
		open_flag = *(const int *)ctx->op;

	if (ctx->pathname && !IS_ERR(ctx->pathname) && ctx->pathname->name) {
		enum fv_match_result pre = fv_classify_raw_at_opts(uid, ctx->dfd,
								   ctx->pathname->name,
								   false,
								   !(open_flag & O_CREAT));

		if (pre == FV_MATCH_UNICODE_GUARD) {
			atomic64_inc(&fv_stat_unicode_guard);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		if (pre == FV_MATCH_EXACT && (open_flag & O_CREAT) && mut_guard) {
			atomic64_inc(&fv_stat_mutation);
			ctx->override_err = -EPERM;
			return KSH_ACT_BLOCK;
		}
		if (pre != FV_MATCH_NONE) {
			atomic64_inc(&fv_stat_open);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
	}

	return KSH_ACT_CONTINUE;
}

static int fv_vfs_filp_open_post(struct ksh_filp_open_ctx *ctx)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	int open_flag = ctx->op ? *(const int *)ctx->op : 0;

	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	if (!IS_ERR_OR_NULL(ctx->filp)) {
		enum fv_match_result res = fv_match_resolved_path(uid, &ctx->filp->f_path);

		if (res != FV_MATCH_NONE) {
			if (res == FV_MATCH_UNICODE_GUARD)
				atomic64_inc(&fv_stat_unicode_guard);
			else
				atomic64_inc(&fv_stat_open);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		return KSH_ACT_CONTINUE;
	}

	if (interest == 2 && IS_ERR(ctx->filp) &&
	    ctx->pathname && !IS_ERR(ctx->pathname) && ctx->pathname->name) {
		long err = PTR_ERR(ctx->filp);

		if (err == -EEXIST || err == -EISDIR || err == -ENOTDIR ||
		    err == -EACCES || err == -ELOOP) {
			enum fv_match_result err_res =
				fv_classify_raw_at(uid, ctx->dfd, ctx->pathname->name);

			if (err_res == FV_MATCH_EXACT && (open_flag & O_CREAT) && mut_guard) {
				atomic64_inc(&fv_stat_mutation);
				ctx->override_err = -EPERM;
				return KSH_ACT_BLOCK;
			}
			if (err_res != FV_MATCH_NONE) {
				atomic64_inc(&fv_stat_open);
				ctx->override_err = -ENOENT;
				return KSH_ACT_BLOCK;
			}
		}
	}

	return KSH_ACT_CONTINUE;
}

/* =========================================================================
 * Shared VFS Chain Hook 3d: path_openat() via KShunt Hub
 *   Never dereferences version-private struct nameidata.
 *   (T7: NEVER call fput() in path_openat_post; Hub releases file once on BLOCK)
 * ========================================================================= */

static inline void fv_extract_open_syscall_args(const struct open_flags *op,
						int *dfd_out,
						const char __user **ufilename_out,
						int *open_flag_out)
{
	struct pt_regs *regs = task_pt_regs(current);

	*dfd_out = AT_FDCWD;
	*ufilename_out = NULL;
	*open_flag_out = op ? *(const int *)op : 0;

	if (!regs || !user_mode(regs))
		return;

#ifdef CONFIG_COMPAT
	if (is_compat_task()) {
		if (regs->syscallno == 322 || regs->syscallno == 437) {
			*dfd_out = (int)(s32)regs->regs[0];
			*ufilename_out = (const char __user *)(uintptr_t)(uint32_t)regs->regs[1];
		} else if (regs->syscallno == 5 || regs->syscallno == 8) {
			*dfd_out = AT_FDCWD;
			*ufilename_out = (const char __user *)(uintptr_t)(uint32_t)regs->regs[0];
		}
		return;
	}
#endif
	if (regs->syscallno == 56 || regs->syscallno == 437) {
		*dfd_out = (int)(s32)regs->regs[0];
		*ufilename_out = (const char __user *)regs->regs[1];
	}
}

static int fv_vfs_path_openat_pre(struct ksh_path_openat_ctx *ctx)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);
	const char __user *ufilename = NULL;
	int dfd = AT_FDCWD;
	int open_flag = 0;

	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	fv_extract_open_syscall_args(ctx->op, &dfd, &ufilename, &open_flag);

	if (interest == 1) {
		if (!ufilename || !(ctx->flags & LOOKUP_RCU))
			return KSH_ACT_CONTINUE;
		if (!fv_user_path_maybe_non_ascii(ufilename))
			return KSH_ACT_CONTINUE;
	}

	/*
	 * Always keep ctx->priv == NULL across orig_path_openat so KShunt
	 * v2.0.0 split pre/post inflight releases this leaf before any
	 * blocking open (e.g. f_cdev_open / fifo_open).
	 */
	if (ufilename && (ctx->flags & LOOKUP_RCU)) {
		long pre = fv_open_user_precheck(uid, interest, mut_guard,
						 dfd, ufilename, open_flag, NULL);
		if (pre < 0) {
			ctx->override_err = (int)pre;
			return KSH_ACT_BLOCK;
		}
	}

	return KSH_ACT_CONTINUE;
}

static int fv_vfs_path_openat_post(struct ksh_path_openat_ctx *ctx)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (likely(interest == 0))
		return KSH_ACT_CONTINUE;

	if (!IS_ERR_OR_NULL(ctx->filp)) {
		enum fv_match_result res = fv_match_resolved_path(uid, &ctx->filp->f_path);

		if (res != FV_MATCH_NONE) {
			if (res == FV_MATCH_UNICODE_GUARD)
				atomic64_inc(&fv_stat_unicode_guard);
			else
				atomic64_inc(&fv_stat_open);
			ctx->override_err = -ENOENT;
			return KSH_ACT_BLOCK;
		}
		return KSH_ACT_CONTINUE;
	}

	if (interest == 2 && IS_ERR(ctx->filp)) {
		long err = PTR_ERR(ctx->filp);

		if (err == -EEXIST || err == -EISDIR || err == -ENOTDIR ||
		    err == -EACCES || err == -ELOOP) {
			const char __user *ufilename = NULL;
			int dfd = AT_FDCWD;
			int open_flag = 0;

			fv_extract_open_syscall_args(ctx->op, &dfd, &ufilename, &open_flag);
			if (ufilename) {
				char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

				if (kbuf) {
					if (fv_copy_user_path(ufilename, kbuf, PATH_MAX) == 0) {
						long mapped = fv_open_user_post_err(
							uid, interest, mut_guard,
							dfd, kbuf, open_flag, err);
						kfree(kbuf);
						if (mapped != err) {
							ctx->override_err = (int)mapped;
							return KSH_ACT_BLOCK;
						}
						return KSH_ACT_CONTINUE;
					}
					kfree(kbuf);
				}
			}
		}
	}

	return KSH_ACT_CONTINUE;
}

static noinline void fv_adjust_dir_nlink(const struct path *path,
					 struct kstat *stat, u32 request_mask);

static int fv_vfs_getattr_post(struct ksh_getattr_ctx *ctx)
{
	if (ctx->orig_ret == 0)
		fv_adjust_dir_nlink(ctx->path, ctx->stat, ctx->request_mask);
	return KSH_ACT_CONTINUE;
}

static const struct ksh_vfs_ops fv_vfs_ops = {
	.name = "fuseveil",
	.priority = 10,
	.dir_begin = fv_vfs_dir_begin,
	.dirent_hide = fv_vfs_dirent_hide,
	.dir_end = fv_vfs_dir_end,
	.lookup_pre = fv_vfs_lookup_pre,
	.lookup_post = fv_vfs_lookup_post,
	.lookup_cleanup = NULL,
	.filp_open_pre = fv_vfs_filp_open_pre,
	.filp_open_post = fv_vfs_filp_open_post,
	.filp_open_cleanup = NULL,
	.path_openat_pre = fv_vfs_path_openat_pre,
	.path_openat_post = fv_vfs_path_openat_post,
	.path_openat_cleanup = NULL,
	.user_path_pre = fv_vfs_user_path_pre,
	.user_path_post = fv_vfs_user_path_post,
	.user_path_cleanup = NULL,
	.getattr_pre = NULL,
	.getattr_post = fv_vfs_getattr_post,
	.getattr_cleanup = NULL,
};

/* =========================================================================
 * Hooks 4-8: Mutation guards (mkdirat, mknodat, unlinkat, rmdir, renameat2)
 * All include pure-ASCII fast path for interest == 1 to keep system overhead ~0.
 * ========================================================================= */

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 14, 0)
static long fv_hook_do_mkdirat_impl(int dfd, const char __user *pathname, umode_t mode)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		if (interest == 1 && !fv_user_path_maybe_non_ascii(pathname))
			return fv_orig_do_mkdirat(dfd, pathname, mode);
		{
			char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

			if (kbuf) {
				if (fv_copy_user_path(pathname, kbuf, PATH_MAX) == 0 &&
				    (interest == 2 || fv_str_has_non_ascii(kbuf))) {
					enum fv_match_result res = fv_classify_raw_at(uid, dfd, kbuf);

					if (res != FV_MATCH_NONE) {
						kfree(kbuf);
						atomic64_inc(&fv_stat_mutation);
						return (res == FV_MATCH_EXACT) ? -EACCES : -ENOENT;
					}
				}
				kfree(kbuf);
			}
		}
	}
	return fv_orig_do_mkdirat(dfd, pathname, mode);
}

FV_HOOK_NO_TAIL long fv_hook_do_mkdirat(int dfd, const char __user *pathname, umode_t mode)
{
	long ret;

	fv_inflight_enter(FV_RAW_DO_MKDIRAT);
	ret = fv_hook_do_mkdirat_impl(dfd, pathname, mode);
	fv_inflight_exit(FV_RAW_DO_MKDIRAT);
	return ret;
}

static long fv_hook_do_mknodat_impl(int dfd, const char __user *filename,
				    umode_t mode, unsigned int dev)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		if (interest == 1 && !fv_user_path_maybe_non_ascii(filename))
			return fv_orig_do_mknodat(dfd, filename, mode, dev);
		{
			char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

			if (kbuf) {
				if (fv_copy_user_path(filename, kbuf, PATH_MAX) == 0 &&
				    (interest == 2 || fv_str_has_non_ascii(kbuf))) {
					enum fv_match_result res = fv_classify_raw_at(uid, dfd, kbuf);

					if (res != FV_MATCH_NONE) {
						kfree(kbuf);
						atomic64_inc(&fv_stat_mutation);
						return (res == FV_MATCH_EXACT) ? -EPERM : -ENOENT;
					}
				}
				kfree(kbuf);
			}
		}
	}
	return fv_orig_do_mknodat(dfd, filename, mode, dev);
}

FV_HOOK_NO_TAIL long fv_hook_do_mknodat(int dfd, const char __user *filename,
					umode_t mode, unsigned int dev)
{
	long ret;

	fv_inflight_enter(FV_RAW_DO_MKNODAT);
	ret = fv_hook_do_mknodat_impl(dfd, filename, mode, dev);
	fv_inflight_exit(FV_RAW_DO_MKNODAT);
	return ret;
}

static int fv_hook_do_renameat2_impl(int olddfd, const char __user *oldname,
				     int newdfd, const char __user *newname,
				     unsigned int flags)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		if (interest == 1 &&
		    !fv_user_path_maybe_non_ascii(oldname) &&
		    !fv_user_path_maybe_non_ascii(newname))
			return fv_orig_do_renameat2(olddfd, oldname, newdfd, newname, flags);
		{
			char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

			if (kbuf) {
				if (fv_copy_user_path(oldname, kbuf, PATH_MAX) == 0 &&
				    (interest == 2 || fv_str_has_non_ascii(kbuf)) &&
				    fv_classify_raw_at(uid, olddfd, kbuf) != FV_MATCH_NONE) {
					kfree(kbuf);
					atomic64_inc(&fv_stat_mutation);
					return -ENOENT;
				}
				if (fv_copy_user_path(newname, kbuf, PATH_MAX) == 0 &&
				    (interest == 2 || fv_str_has_non_ascii(kbuf))) {
					enum fv_match_result to_res =
						fv_classify_raw_at(uid, newdfd, kbuf);

					if (to_res != FV_MATCH_NONE) {
						kfree(kbuf);
						atomic64_inc(&fv_stat_mutation);
						return (to_res == FV_MATCH_EXACT) ? -EACCES : -ENOENT;
					}
				}
				kfree(kbuf);
			}
		}
	}
	return fv_orig_do_renameat2(olddfd, oldname, newdfd, newname, flags);
}

FV_HOOK_NO_TAIL int fv_hook_do_renameat2(int olddfd, const char __user *oldname,
					 int newdfd, const char __user *newname,
					 unsigned int flags)
{
	int ret;

	fv_inflight_enter(FV_RAW_DO_RENAMEAT2);
	ret = fv_hook_do_renameat2_impl(olddfd, oldname, newdfd, newname, flags);
	fv_inflight_exit(FV_RAW_DO_RENAMEAT2);
	return ret;
}
#else
static int fv_hook_do_mkdirat_impl(int dfd, struct filename *name, umode_t mode)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		if (interest == 2 || fv_str_has_non_ascii(name->name)) {
			enum fv_match_result res = fv_classify_raw_at(uid, dfd, name->name);

			if (res != FV_MATCH_NONE) {
				if (fv_slot_consumes_filename[FV_RAW_DO_MKDIRAT])
					fv_call_putname(name);
				atomic64_inc(&fv_stat_mutation);
				return (res == FV_MATCH_EXACT) ? -EACCES : -ENOENT;
			}
		}
	}
	return fv_orig_do_mkdirat(dfd, name, mode);
}

FV_HOOK_NO_TAIL int fv_hook_do_mkdirat(int dfd, struct filename *name, umode_t mode)
{
	int ret;

	fv_inflight_enter(FV_RAW_DO_MKDIRAT);
	ret = fv_hook_do_mkdirat_impl(dfd, name, mode);
	fv_inflight_exit(FV_RAW_DO_MKDIRAT);
	return ret;
}

static int fv_hook_do_mknodat_impl(int dfd, struct filename *name,
				   umode_t mode, unsigned int dev)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		if (interest == 2 || fv_str_has_non_ascii(name->name)) {
			enum fv_match_result res = fv_classify_raw_at(uid, dfd, name->name);

			if (res != FV_MATCH_NONE) {
				if (fv_slot_consumes_filename[FV_RAW_DO_MKNODAT])
					fv_call_putname(name);
				atomic64_inc(&fv_stat_mutation);
				return (res == FV_MATCH_EXACT) ? -EPERM : -ENOENT;
			}
		}
	}
	return fv_orig_do_mknodat(dfd, name, mode, dev);
}

FV_HOOK_NO_TAIL int fv_hook_do_mknodat(int dfd, struct filename *name,
				       umode_t mode, unsigned int dev)
{
	int ret;

	fv_inflight_enter(FV_RAW_DO_MKNODAT);
	ret = fv_hook_do_mknodat_impl(dfd, name, mode, dev);
	fv_inflight_exit(FV_RAW_DO_MKNODAT);
	return ret;
}

static int fv_hook_do_renameat2_impl(int olddfd, struct filename *from,
				     int newdfd, struct filename *to,
				     unsigned int flags)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		int block_err = 0;

		if (from && !IS_ERR(from) && from->name &&
		    (interest == 2 || fv_str_has_non_ascii(from->name)) &&
		    fv_classify_raw_at(uid, olddfd, from->name) != FV_MATCH_NONE) {
			block_err = -ENOENT;
		} else if (to && !IS_ERR(to) && to->name &&
			   (interest == 2 || fv_str_has_non_ascii(to->name))) {
			enum fv_match_result to_res =
				fv_classify_raw_at(uid, newdfd, to->name);

			if (to_res != FV_MATCH_NONE)
				block_err = (to_res == FV_MATCH_EXACT) ? -EACCES : -ENOENT;
		}

		if (block_err) {
			if (fv_slot_consumes_filename[FV_RAW_DO_RENAMEAT2]) {
				fv_call_putname(from);
				fv_call_putname(to);
			}
			atomic64_inc(&fv_stat_mutation);
			return block_err;
		}
	}
	return fv_orig_do_renameat2(olddfd, from, newdfd, to, flags);
}

FV_HOOK_NO_TAIL int fv_hook_do_renameat2(int olddfd, struct filename *from,
					 int newdfd, struct filename *to,
					 unsigned int flags)
{
	int ret;

	fv_inflight_enter(FV_RAW_DO_RENAMEAT2);
	ret = fv_hook_do_renameat2_impl(olddfd, from, newdfd, to, flags);
	fv_inflight_exit(FV_RAW_DO_RENAMEAT2);
	return ret;
}
#endif

static int fv_hook_do_unlinkat_impl(int dfd, struct filename *name)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		if (interest == 2 || fv_str_has_non_ascii(name->name)) {
			if (fv_classify_raw_at_masked(uid, dfd, name->name) != FV_MATCH_NONE) {
				if (fv_slot_consumes_filename[FV_RAW_DO_UNLINKAT])
					fv_call_putname(name);
				atomic64_inc(&fv_stat_mutation);
				return -ENOENT;
			}
		}
	}
	return fv_orig_do_unlinkat(dfd, name);
}

FV_HOOK_NO_TAIL int fv_hook_do_unlinkat(int dfd, struct filename *name)
{
	int ret;

	fv_inflight_enter(FV_RAW_DO_UNLINKAT);
	ret = fv_hook_do_unlinkat_impl(dfd, name);
	fv_inflight_exit(FV_RAW_DO_UNLINKAT);
	return ret;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 14, 0)
static long fv_hook_do_rmdir_impl(int dfd, const char __user *pathname)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard)) {
		if (interest == 1 && !fv_user_path_maybe_non_ascii(pathname))
			return fv_orig_do_rmdir(dfd, pathname);
		{
			char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

			if (kbuf) {
				if (fv_copy_user_path(pathname, kbuf, PATH_MAX) == 0 &&
				    (interest == 2 || fv_str_has_non_ascii(kbuf)) &&
				    fv_classify_raw_at_masked(uid, dfd, kbuf) != FV_MATCH_NONE) {
					kfree(kbuf);
					atomic64_inc(&fv_stat_mutation);
					return -ENOENT;
				}
				kfree(kbuf);
			}
		}
	}
	return fv_orig_do_rmdir(dfd, pathname);
}

FV_HOOK_NO_TAIL long fv_hook_do_rmdir(int dfd, const char __user *pathname)
{
	long ret;

	fv_inflight_enter(FV_RAW_DO_RMDIR);
	ret = fv_hook_do_rmdir_impl(dfd, pathname);
	fv_inflight_exit(FV_RAW_DO_RMDIR);
	return ret;
}
#else
static int fv_hook_do_rmdir_impl(int dfd, struct filename *name)
{
	uint32_t uid = fv_current_uid_val();
	bool mut_guard = false;
	int interest = fv_check_uid_interest(uid, &mut_guard);

	if (unlikely(interest >= 1 && mut_guard && name && !IS_ERR(name) && name->name)) {
		if (interest == 2 || fv_str_has_non_ascii(name->name)) {
			if (fv_classify_raw_at_masked(uid, dfd, name->name) != FV_MATCH_NONE) {
				if (fv_slot_consumes_filename[FV_RAW_DO_RMDIR])
					fv_call_putname(name);
				atomic64_inc(&fv_stat_mutation);
				return -ENOENT;
			}
		}
	}
	return fv_orig_do_rmdir(dfd, name);
}

FV_HOOK_NO_TAIL int fv_hook_do_rmdir(int dfd, struct filename *name)
{
	int ret;

	fv_inflight_enter(FV_RAW_DO_RMDIR);
	ret = fv_hook_do_rmdir_impl(dfd, name);
	fv_inflight_exit(FV_RAW_DO_RMDIR);
	return ret;
}
#endif

/* =========================================================================
 * Shared VFS Chain Hook 6 helper: vfs_getattr / vfs_getattr_nosec -
 * keep parent directory st_nlink consistent with filtered readdir DT_DIR
 * count (closes st_nlink - 2 side-channel)
 * ========================================================================= */

struct fv_nlink_ctx {
	struct dir_context ctx;
	uint32_t uid;
	bool is_public;
	const char *parent_rel;
	size_t parent_len;
	unsigned int hidden_dirs;
	unsigned int seen;
};

static FV_FILLDIR_RET fv_nlink_count_actor(struct dir_context *ctx, const char *name,
					   int namlen, loff_t offset, u64 ino,
					   unsigned int d_type)
{
	struct fv_nlink_ctx *nctx = container_of(ctx, struct fv_nlink_ctx, ctx);

	nctx->seen++;
	if (d_type == DT_DIR && namlen > 0) {
		struct fv_policy_rcu *pol;
		bool hide = false;

		rcu_read_lock();
		pol = rcu_dereference(fv_active_policy);
		if (pol) {
			hide = fv_policy_should_hide_dirent(&pol->view, nctx->uid,
							    nctx->is_public,
							    nctx->parent_rel,
							    nctx->parent_len,
							    name, (size_t)namlen);
		}
		rcu_read_unlock();

		if (hide)
			nctx->hidden_dirs++;
	}
	return FV_FILLDIR_CONT;
}

static noinline unsigned int fv_count_hidden_subdirs(const struct path *dir_path,
						     uint32_t uid, bool is_public,
						     const char *rel, size_t rel_len)
{
	struct file *dir_file;
	struct fv_nlink_ctx nctx;
	unsigned int iters = 0;

	dir_file = dentry_open(dir_path, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(dir_file))
		return 0;

	memset(&nctx, 0, sizeof(nctx));
	nctx.ctx.actor = fv_nlink_count_actor;
	nctx.ctx.pos = 0;
	nctx.uid = uid;
	nctx.is_public = is_public;
	nctx.parent_rel = rel;
	nctx.parent_len = rel_len;

	while (!signal_pending(current) && iters++ < 1024U) {
		loff_t before_pos = nctx.ctx.pos;
		int err;

		nctx.seen = 0;
		/*
		 * Direct iterate_dir() from fuseveil.ko never matches KShunt's
		 * getdents*-only caller filter -> zero recursion.
		 */
		err = iterate_dir(dir_file, &nctx.ctx);
		if (err < 0 || nctx.seen == 0 || nctx.ctx.pos == before_pos)
			break;
	}

	fput(dir_file);
	return nctx.hidden_dirs;
}

static noinline void fv_adjust_dir_nlink(const struct path *path,
					 struct kstat *stat, u32 request_mask)
{
	uint32_t uid;
	char *pbuf = NULL;
	const char *p;
	size_t plen = 0;
	bool is_public = false;
	const char *rel = NULL;
	size_t rel_len = 0;
	bool may_hide = false;
	struct fv_policy_rcu *pol;

	if (!path || !stat || !S_ISDIR(stat->mode) || stat->nlink <= 2U)
		return;

	if (!(request_mask & STATX_NLINK))
		return;

	uid = fv_current_uid_val();
	if (likely(fv_check_uid_interest(uid, NULL) < 2))
		return;

	p = fv_path_to_str_alloc(path, &pbuf, &plen);
	if (!p || !fv_extract_storage_root(p, plen, &is_public, &rel, &rel_len)) {
		kfree(pbuf);
		return;
	}

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol) {
		may_hide = fv_policy_dir_may_hide_children(&pol->view, uid, is_public,
							   rel, rel_len);
	}
	rcu_read_unlock();

	if (may_hide) {
		unsigned int hidden_dirs =
			fv_count_hidden_subdirs(path, uid, is_public, rel, rel_len);

		if (hidden_dirs > 0) {
			if (stat->nlink > 2U + hidden_dirs)
				stat->nlink -= hidden_dirs;
			else
				stat->nlink = 2U;
		}
	}

	kfree(pbuf);
}

#endif /* _FV_HOOKS_C */
