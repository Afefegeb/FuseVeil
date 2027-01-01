// SPDX-License-Identifier: Apache-2.0
/*
 * fvctl - Freestanding ARM64 control CLI, policy blob compiler, and
 * per-UID filesystem probe utility for FuseVeil.
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 * Policy model and probe actions inspired by XiaoTong6666/FuseHide (Apache-2.0).
 *
 * Build freestanding ARM64 (zero libc / NDK required):
 *   clang --target=aarch64-linux-gnu -fuse-ld=lld -ffreestanding -nostdlib -static -Os \
 *     -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
 *     -fno-unwind-tables -Wl,--build-id=none -o fvctl tools/fvctl.c
 */

#ifdef FVCTL_HOST_TEST
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#else
#define FV_FREESTANDING
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long uint64_t;
typedef long int64_t;
typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned long uintptr_t;
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
typedef _Bool bool;
#define true 1
#define false 0
#endif
#ifndef NULL
#define NULL ((void *)0)
#endif
#define EINVAL 22
#define ENOMEM 12
#define ENOENT 2
#define EACCES 13
#define EEXIST 17
#define EPERM  1
#define ENOTDIR 20
#define EISDIR 21
#define ENOTEMPTY 39
#define EROFS 30
#define ELOOP 40
#define ENOSPC 28
#endif

#ifndef FVCTL_HOST_TEST
/* Minimal freestanding memory/string primitives needed by shared headers */
static void *fv_memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;

	while (n--)
		*d++ = *s++;
	return dst;
}

static void *fv_memset(void *dst, int c, size_t n)
{
	uint8_t *d = (uint8_t *)dst;

	while (n--)
		*d++ = (uint8_t)c;
	return dst;
}

static int fv_memcmp(const void *a, const void *b, size_t n)
{
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;

	while (n--) {
		if (*pa != *pb)
			return (int)*pa - (int)*pb;
		pa++;
		pb++;
	}
	return 0;
}

static const void *fv_memchr(const void *s, int c, size_t n)
{
	const uint8_t *p = (const uint8_t *)s;

	while (n--) {
		if (*p == (uint8_t)c)
			return p;
		p++;
	}
	return NULL;
}

static size_t fv_strlen(const char *s)
{
	size_t n = 0;

	while (s && s[n])
		n++;
	return n;
}

static int fv_strcmp(const char *a, const char *b)
{
	while (*a && (*a == *b)) {
		a++;
		b++;
	}
	return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

#define memcpy  fv_memcpy
#define memset  fv_memset
#define memcmp  fv_memcmp
#define memchr  fv_memchr
#define strlen  fv_strlen
#define strcmp  fv_strcmp
#endif

#include "../include/fuseveil_uapi.h"
#include "../kernel/fv_unicode.h"
#include "../kernel/fv_policy.h"
#include "../core/userspace/ksh_hma_pkg.h"

/* =========================================================================
 * ARM64 Linux syscall wrappers (freestanding)
 * ========================================================================= */

#ifndef FVCTL_HOST_TEST

#define SYS_mkdirat      34
#define SYS_unlinkat     35
#define SYS_faccessat    48
#define SYS_openat       56
#define SYS_close        57
#define SYS_getdents64   61
#define SYS_read         63
#define SYS_write        64
#define SYS_newfstatat   79
#define SYS_exit_group   94
#define SYS_setresuid    147
#define SYS_setresgid    149
#define SYS_setgroups    159
#define SYS_renameat2    276

#define AT_FDCWD            (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR        0x200

#define O_RDONLY            0
#define O_WRONLY            1
#define O_CREAT             0100
#define O_EXCL              0200
#define O_DIRECTORY         040000

struct linux_stat_arm64 {
	uint64_t st_dev;
	uint64_t st_ino;
	uint32_t st_mode;
	uint32_t st_nlink;
	uint32_t st_uid;
	uint32_t st_gid;
	uint64_t st_rdev;
	uint64_t __pad1;
	int64_t  st_size;
	int32_t  st_blksize;
	int32_t  __pad2;
	int64_t  st_blocks;
	int64_t  st_atime;
	int64_t  st_atime_nsec;
	int64_t  st_mtime;
	int64_t  st_mtime_nsec;
	int64_t  st_ctime;
	int64_t  st_ctime_nsec;
	uint32_t __unused4;
	uint32_t __unused5;
};

struct linux_dirent64 {
	uint64_t d_ino;
	int64_t  d_off;
	uint16_t d_reclen;
	uint8_t  d_type;
	char     d_name[];
};

static inline long sc1(long nr, long a0)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
	return x0;
}

static inline long sc2(long nr, long a0, long a1)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
	return x0;
}

static inline long sc3(long nr, long a0, long a1, long a2)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
	return x0;
}

static inline long sc4(long nr, long a0, long a1, long a2, long a3)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
	return x0;
}

static inline long sc5(long nr, long a0, long a1, long a2, long a3, long a4)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	register long x4 __asm__("x4") = a4;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
	return x0;
}

/* Buffered output helpers */
static char g_outbuf[4096];
static size_t g_outlen = 0;

static void out_flush(int fd)
{
	size_t off = 0;

	while (off < g_outlen) {
		long r = sc3(SYS_write, fd, (long)(g_outbuf + off), (long)(g_outlen - off));
		if (r <= 0)
			break;
		off += (size_t)r;
	}
	g_outlen = 0;
}

static void out_bytes(const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (g_outlen >= sizeof(g_outbuf))
			out_flush(1);
		g_outbuf[g_outlen++] = s[i];
	}
}

static void out_str(const char *s)
{
	out_bytes(s, strlen(s));
}

static void out_char(char c)
{
	out_bytes(&c, 1);
}

static void out_u64(uint64_t v)
{
	char tmp[24];
	int i = 0;

	if (v == 0) {
		out_char('0');
		return;
	}
	while (v > 0 && i < (int)sizeof(tmp)) {
		tmp[i++] = (char)('0' + (v % 10U));
		v /= 10U;
	}
	while (i > 0)
		out_char(tmp[--i]);
}

static void out_i64(int64_t v)
{
	if (v < 0) {
		out_char('-');
		out_u64((uint64_t)(-v));
	} else {
		out_u64((uint64_t)v);
	}
}

static void out_oct(uint32_t v)
{
	char tmp[16];
	int i = 0;

	if (v == 0) {
		out_char('0');
		return;
	}
	while (v > 0 && i < (int)sizeof(tmp)) {
		tmp[i++] = (char)('0' + (v & 7U));
		v >>= 3;
	}
	while (i > 0)
		out_char(tmp[--i]);
}

static void out_json_escaped(const char *s, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	out_char('"');
	for (i = 0; i < len; i++) {
		uint8_t c = (uint8_t)s[i];
		if (c == '"' || c == '\\') {
			out_char('\\');
			out_char((char)c);
		} else if (c == '\n') {
			out_str("\\n");
		} else if (c == '\r') {
			out_str("\\r");
		} else if (c == '\t') {
			out_str("\\t");
		} else if (c < 0x20U) {
			out_str("\\u00");
			out_char(hex[(c >> 4) & 0xfU]);
			out_char(hex[c & 0xfU]);
		} else {
			out_char((char)c);
		}
	}
	out_char('"');
}

static const char *errno_name(int err)
{
	switch (err) {
	case 0: return "OK";
	case EPERM: return "EPERM";
	case ENOENT: return "ENOENT";
	case EACCES: return "EACCES";
	case EEXIST: return "EEXIST";
	case ENOTDIR: return "ENOTDIR";
	case EISDIR: return "EISDIR";
	case EINVAL: return "EINVAL";
	case ENOSPC: return "ENOSPC";
	case EROFS: return "EROFS";
	case ENOTEMPTY: return "ENOTEMPTY";
	case ELOOP: return "ELOOP";
	default: return "ERR";
	}
}

static int fv_ctl_invoke(uint32_t cmd, uint32_t arg0, void *data, uint32_t data_len,
			 uint32_t *out_len_out, int32_t *ret_code_out)
{
	struct fv_ctl_msg msg;

	memset(&msg, 0, sizeof(msg));
	msg.magic = FV_CTL_MSG_MAGIC;
	msg.proto_ver = FV_PROTO_VERSION;
	msg.cmd = cmd;
	msg.arg0 = arg0;
	msg.data_ptr = (uint64_t)(uintptr_t)data;
	msg.data_len = data_len;

	(void)sc4(SYS_newfstatat, (long)FV_CTL_DFD_MAGIC, (long)FV_CTL_MAGIC_PATH,
		  (long)&msg, (long)AT_SYMLINK_NOFOLLOW);

	if (msg.reply_magic != FV_CTL_ACK_MAGIC && msg.reply_magic != FV_CTL_NACK_MAGIC)
		return -ENOENT;
	if (out_len_out)
		*out_len_out = msg.out_len;
	if (ret_code_out)
		*ret_code_out = msg.ret_code;
	return msg.ret_code;
}
#endif /* !FVCTL_HOST_TEST */

/* =========================================================================
 * INI Config Parser & Binary Policy Blob Compiler (host-testable!)
 * ========================================================================= */

#define FV_BUILD_MAX_RULES     512U
#define FV_BUILD_MAX_ENTRIES   2048U
#define FV_BUILD_MAX_STRTAB    (96U * 1024U)
#define FV_BUILD_MAX_FILE      (128U * 1024U)

struct fv_tmp_entry {
	uint32_t str_off;
	uint16_t str_len;
	uint8_t  kind;
	uint32_t hash;
	int32_t  owner_rule; /* -1=global, -2=exempt_root, -3=exempt_public, >=0=rule idx */
};

struct fv_tmp_rule {
	uint32_t uid;
	uint32_t flags;
};

struct fv_compiler {
	uint32_t flags;
	struct fv_tmp_rule rules[FV_BUILD_MAX_RULES];
	uint32_t rule_cnt;
	struct fv_tmp_entry entries[FV_BUILD_MAX_ENTRIES];
	uint32_t entry_cnt;
	char strtab[FV_BUILD_MAX_STRTAB];
	uint32_t strtab_len;
};

static struct fv_compiler g_comp;
#ifndef FVCTL_HOST_TEST
static uint8_t g_blob_buf[FV_MAX_BLOB_SIZE];
#endif

static bool parse_u32(const char *s, size_t len, uint32_t *out)
{
	uint64_t v = 0;
	size_t i;

	if (!s || len == 0)
		return false;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return false;
		v = v * 10U + (uint64_t)(s[i] - '0');
		if (v > 0xffffffffULL)
			return false;
	}
	*out = (uint32_t)v;
	return true;
}

static int fv_comp_find_or_add_rule(struct fv_compiler *c, uint32_t uid, uint32_t add_flags)
{
	uint32_t i;

	for (i = 0; i < c->rule_cnt; i++) {
		if (c->rules[i].uid == uid) {
			c->rules[i].flags |= add_flags;
			return (int)i;
		}
	}
	if (c->rule_cnt >= FV_BUILD_MAX_RULES)
		return -ENOSPC;
	i = c->rule_cnt++;
	c->rules[i].uid = uid;
	c->rules[i].flags = add_flags;
	return (int)i;
}

static int fv_comp_add_entry(struct fv_compiler *c, int32_t owner_rule,
			     const char *raw, size_t raw_len, bool is_exempt)
{
	char canon[FV_MAX_PATH_LEN];
	size_t clen;
	uint8_t kind;
	uint32_t hash;
	uint32_t i;
	bool strip_ign = (c->flags & FV_FLAG_STRIP_IGNORABLES) != 0;
	bool casefold = (c->flags & FV_FLAG_CASEFOLD_MATCH) != 0;

	clen = fv_canonicalize_str(raw, raw_len, canon, sizeof(canon),
				   strip_ign, casefold, true, NULL);
	if (clen == (size_t)-1 || clen == 0)
		return 0;

	if (is_exempt) {
		if (memchr(canon, '/', clen) != NULL)
			return 0; /* exemptions are 1st-level entry names */
		kind = FV_ENTRY_EXEMPT;
	} else {
		kind = (memchr(canon, '/', clen) != NULL) ? FV_ENTRY_REL_PATH : FV_ENTRY_ROOT_NAME;
	}

	hash = fv_fnv1a_32(canon, (uint32_t)clen);

	/* Deduplicate within same owner & kind */
	for (i = 0; i < c->entry_cnt; i++) {
		if (c->entries[i].owner_rule == owner_rule &&
		    c->entries[i].kind == kind &&
		    c->entries[i].str_len == clen &&
		    c->entries[i].hash == hash &&
		    memcmp(c->strtab + c->entries[i].str_off, canon, clen) == 0)
			return 0;
	}

	if (c->entry_cnt >= FV_BUILD_MAX_ENTRIES)
		return -ENOSPC;
	if (c->strtab_len + clen + 1U > FV_BUILD_MAX_STRTAB)
		return -ENOSPC;

	i = c->entry_cnt++;
	c->entries[i].str_off = c->strtab_len;
	c->entries[i].str_len = (uint16_t)clen;
	c->entries[i].kind = kind;
	c->entries[i].hash = hash;
	c->entries[i].owner_rule = owner_rule;

	memcpy(c->strtab + c->strtab_len, canon, clen);
	c->strtab[c->strtab_len + clen] = '\0';
	c->strtab_len += (uint32_t)clen + 1U;
	return 0;
}

static bool str_eq_lit(const char *s, size_t len, const char *lit)
{
	size_t l = strlen(lit);

	return len == l && memcmp(s, lit, l) == 0;
}

static int fv_compile_ini_to_blob(const char *text, size_t text_len,
				  uint8_t *out_blob, uint32_t out_cap,
				  uint32_t *out_size)
{
	enum {
		SEC_TOP = 0,
		SEC_GLOBAL_TARGETS,
		SEC_EXEMPT_ROOT,
		SEC_EXEMPT_PUBLIC,
		SEC_GLOBAL_UIDS,
		SEC_UID_RULE,
	} section = SEC_TOP;
	int cur_rule_idx = -1;
	size_t pos = 0;
	uint32_t order[FV_BUILD_MAX_RULES];
	uint32_t i, j;
	uint32_t off_rules, off_entries, off_strtab, total_size;
	struct fv_policy_blob_hdr *hdr;
	struct fv_uid_rule_desc *out_rules;
	struct fv_path_entry *out_entries;
	uint32_t emitted = 0;
	struct fv_policy_view verify;

	memset(&g_comp, 0, sizeof(g_comp));
	g_comp.flags = FV_DEFAULT_FLAGS;

	while (pos < text_len) {
		size_t line_start = pos;
		size_t line_end, a, b;

		while (pos < text_len && text[pos] != '\n')
			pos++;
		line_end = pos;
		if (pos < text_len && text[pos] == '\n')
			pos++;

		/* Trim whitespace & CR */
		a = line_start;
		b = line_end;
		while (a < b && (text[a] == ' ' || text[a] == '\t' || text[a] == '\r'))
			a++;
		while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t' || text[b - 1] == '\r'))
			b--;

		if (a >= b || text[a] == '#' || text[a] == ';')
			continue;

		/* Section header [name] */
		if (text[a] == '[' && text[b - 1] == ']' && b - a >= 3) {
			const char *sn = text + a + 1;
			size_t slen = (b - a) - 2;

			cur_rule_idx = -1;
			if (str_eq_lit(sn, slen, "global_targets")) {
				section = SEC_GLOBAL_TARGETS;
			} else if (str_eq_lit(sn, slen, "exempt_root")) {
				section = SEC_EXEMPT_ROOT;
			} else if (str_eq_lit(sn, slen, "exempt_public")) {
				section = SEC_EXEMPT_PUBLIC;
			} else if (str_eq_lit(sn, slen, "global_uids")) {
				section = SEC_GLOBAL_UIDS;
			} else if (slen > 4 && memcmp(sn, "uid:", 4) == 0) {
				const char *spec = sn + 4;
				size_t speclen = slen - 4;
				const char *colon = (const char *)memchr(spec, ':', speclen);
				size_t ulen = colon ? (size_t)(colon - spec) : speclen;
				uint32_t uid = 0;
				uint32_t rflags = FV_UID_FLAG_MATCH_APPID;

				if (colon && str_eq_lit(colon + 1, speclen - ulen - 1, "exact"))
					rflags = 0;

				if (parse_u32(spec, ulen, &uid)) {
					cur_rule_idx = fv_comp_find_or_add_rule(&g_comp, uid, rflags);
					section = (cur_rule_idx >= 0) ? SEC_UID_RULE : SEC_TOP;
				} else {
					section = SEC_TOP;
				}
			} else {
				section = SEC_TOP;
			}
			continue;
		}

		if (section == SEC_TOP) {
			const char *eq = (const char *)memchr(text + a, '=', b - a);
			const char *k, *v;
			size_t klen, vlen;
			bool truthy;

			if (!eq)
				continue;
			k = text + a;
			klen = (size_t)(eq - k);
			v = eq + 1;
			vlen = (size_t)((text + b) - v);
			while (klen > 0 && (k[klen - 1] == ' ' || k[klen - 1] == '\t'))
				klen--;
			while (vlen > 0 && (v[0] == ' ' || v[0] == '\t')) {
				v++;
				vlen--;
			}
			truthy = (vlen > 0 && (v[0] == '1' || v[0] == 't' || v[0] == 'T' || v[0] == 'y'));

			if (str_eq_lit(k, klen, "enabled")) {
				if (truthy) g_comp.flags |= FV_FLAG_ENABLED;
				else g_comp.flags &= ~FV_FLAG_ENABLED;
			} else if (str_eq_lit(k, klen, "hide_all_root")) {
				if (truthy) g_comp.flags |= FV_FLAG_HIDE_ALL_ROOT;
				else g_comp.flags &= ~FV_FLAG_HIDE_ALL_ROOT;
			} else if (str_eq_lit(k, klen, "hide_all_public")) {
				if (truthy) g_comp.flags |= FV_FLAG_HIDE_ALL_PUBLIC;
				else g_comp.flags &= ~FV_FLAG_HIDE_ALL_PUBLIC;
			} else if (str_eq_lit(k, klen, "unicode_android_guard")) {
				if (truthy) g_comp.flags |= FV_FLAG_UNICODE_ANDROID_GUARD;
				else g_comp.flags &= ~FV_FLAG_UNICODE_ANDROID_GUARD;
			} else if (str_eq_lit(k, klen, "casefold_match")) {
				if (truthy) g_comp.flags |= FV_FLAG_CASEFOLD_MATCH;
				else g_comp.flags &= ~FV_FLAG_CASEFOLD_MATCH;
			} else if (str_eq_lit(k, klen, "strip_ignorables")) {
				if (truthy) g_comp.flags |= FV_FLAG_STRIP_IGNORABLES;
				else g_comp.flags &= ~FV_FLAG_STRIP_IGNORABLES;
			} else if (str_eq_lit(k, klen, "mutation_guard")) {
				if (truthy) g_comp.flags |= FV_FLAG_MUTATION_GUARD;
				else g_comp.flags &= ~FV_FLAG_MUTATION_GUARD;
			} else if (str_eq_lit(k, klen, "timing_mask")) {
				if (truthy) g_comp.flags |= FV_FLAG_TIMING_MASK;
				else g_comp.flags &= ~FV_FLAG_TIMING_MASK;
			}
			continue;
		}

		if (section == SEC_GLOBAL_TARGETS) {
			int r = fv_comp_add_entry(&g_comp, -1, text + a, b - a, false);
			if (r)
				return r;
		} else if (section == SEC_EXEMPT_ROOT) {
			int r = fv_comp_add_entry(&g_comp, -2, text + a, b - a, true);
			if (r)
				return r;
		} else if (section == SEC_EXEMPT_PUBLIC) {
			int r = fv_comp_add_entry(&g_comp, -3, text + a, b - a, true);
			if (r)
				return r;
		} else if (section == SEC_GLOBAL_UIDS) {
			const char *colon = (const char *)memchr(text + a, ':', b - a);
			size_t ulen = colon ? (size_t)(colon - (text + a)) : (b - a);
			uint32_t uid = 0;
			uint32_t rflags = FV_UID_FLAG_INHERIT_GLOBAL | FV_UID_FLAG_MATCH_APPID;

			if (colon && str_eq_lit(colon + 1, (b - a) - ulen - 1, "exact"))
				rflags = FV_UID_FLAG_INHERIT_GLOBAL;
			if (parse_u32(text + a, ulen, &uid)) {
				int idx = fv_comp_find_or_add_rule(&g_comp, uid, rflags);
				if (idx < 0)
					return idx;
			}
		} else if (section == SEC_UID_RULE && cur_rule_idx >= 0) {
			if (str_eq_lit(text + a, b - a, "@inherit_global")) {
				g_comp.rules[cur_rule_idx].flags |= FV_UID_FLAG_INHERIT_GLOBAL;
			} else if (str_eq_lit(text + a, b - a, "@hide_all_root")) {
				g_comp.rules[cur_rule_idx].flags |= FV_UID_FLAG_HIDE_ALL_ROOT;
			} else if (str_eq_lit(text + a, b - a, "@hide_all_public")) {
				g_comp.rules[cur_rule_idx].flags |= FV_UID_FLAG_HIDE_ALL_PUBLIC;
			} else {
				int r = fv_comp_add_entry(&g_comp, cur_rule_idx, text + a, b - a, false);
				if (r)
					return r;
			}
		}
	}

	/* Sort rule indices ascending by uid (insertion sort, N <= 512) */
	for (i = 0; i < g_comp.rule_cnt; i++)
		order[i] = i;
	for (i = 1; i < g_comp.rule_cnt; i++) {
		uint32_t key = order[i];
		uint32_t key_uid = g_comp.rules[key].uid;

		j = i;
		while (j > 0 && g_comp.rules[order[j - 1]].uid > key_uid) {
			order[j] = order[j - 1];
			j--;
		}
		order[j] = key;
	}

	off_rules = (uint32_t)sizeof(struct fv_policy_blob_hdr);
	off_entries = off_rules + g_comp.rule_cnt * (uint32_t)sizeof(struct fv_uid_rule_desc);
	off_strtab = off_entries + g_comp.entry_cnt * (uint32_t)sizeof(struct fv_path_entry);
	total_size = off_strtab + g_comp.strtab_len;
	if (total_size > out_cap)
		return -ENOSPC;

	memset(out_blob, 0, total_size);
	hdr = (struct fv_policy_blob_hdr *)out_blob;
	out_rules = (struct fv_uid_rule_desc *)(out_blob + off_rules);
	out_entries = (struct fv_path_entry *)(out_blob + off_entries);

	hdr->magic = FV_BLOB_MAGIC;
	hdr->version = FV_BLOB_VERSION;
	hdr->total_size = total_size;
	hdr->flags = g_comp.flags;
	hdr->rule_count = g_comp.rule_cnt;
	hdr->entry_count = g_comp.entry_cnt;
	hdr->strtab_size = g_comp.strtab_len;

	/* Pack entries grouped by owner: global (-1), exempt_root (-2), exempt_public (-3), then sorted rules */
	hdr->global_targets_off = emitted;
	for (i = 0; i < g_comp.entry_cnt; i++) {
		if (g_comp.entries[i].owner_rule == -1) {
			out_entries[emitted].str_off = g_comp.entries[i].str_off;
			out_entries[emitted].str_len = g_comp.entries[i].str_len;
			out_entries[emitted].kind = g_comp.entries[i].kind;
			out_entries[emitted].hash = g_comp.entries[i].hash;
			emitted++;
		}
	}
	hdr->global_targets_cnt = emitted - hdr->global_targets_off;

	hdr->root_exempt_off = emitted;
	for (i = 0; i < g_comp.entry_cnt; i++) {
		if (g_comp.entries[i].owner_rule == -2) {
			out_entries[emitted].str_off = g_comp.entries[i].str_off;
			out_entries[emitted].str_len = g_comp.entries[i].str_len;
			out_entries[emitted].kind = g_comp.entries[i].kind;
			out_entries[emitted].hash = g_comp.entries[i].hash;
			emitted++;
		}
	}
	hdr->root_exempt_cnt = emitted - hdr->root_exempt_off;

	hdr->public_exempt_off = emitted;
	for (i = 0; i < g_comp.entry_cnt; i++) {
		if (g_comp.entries[i].owner_rule == -3) {
			out_entries[emitted].str_off = g_comp.entries[i].str_off;
			out_entries[emitted].str_len = g_comp.entries[i].str_len;
			out_entries[emitted].kind = g_comp.entries[i].kind;
			out_entries[emitted].hash = g_comp.entries[i].hash;
			emitted++;
		}
	}
	hdr->public_exempt_cnt = emitted - hdr->public_exempt_off;

	for (i = 0; i < g_comp.rule_cnt; i++) {
		uint32_t orig_idx = order[i];
		uint32_t start = emitted;

		for (j = 0; j < g_comp.entry_cnt; j++) {
			if (g_comp.entries[j].owner_rule == (int32_t)orig_idx) {
				out_entries[emitted].str_off = g_comp.entries[j].str_off;
				out_entries[emitted].str_len = g_comp.entries[j].str_len;
				out_entries[emitted].kind = g_comp.entries[j].kind;
				out_entries[emitted].hash = g_comp.entries[j].hash;
				emitted++;
			}
		}
		out_rules[i].uid = g_comp.rules[orig_idx].uid;
		out_rules[i].flags = g_comp.rules[orig_idx].flags;
		out_rules[i].targets_off = start;
		out_rules[i].targets_cnt = emitted - start;
	}

	if (g_comp.strtab_len > 0)
		memcpy(out_blob + off_strtab, g_comp.strtab, g_comp.strtab_len);

	/* Self-verify with the exact kernel validator */
	if (fv_policy_init_view(&verify, out_blob, total_size) != 0)
		return -EINVAL;

	*out_size = total_size;
	return 0;
}

#ifndef FVCTL_HOST_TEST

/* =========================================================================
 * CLI Commands
 * ========================================================================= */

static int cmd_ping(void)
{
	uint32_t mask = 0;
	int32_t rc = 0;
	int err = fv_ctl_invoke(FV_CMD_PING, 0, NULL, 0, &mask, &rc);

	if (err == 0) {
		out_str("{\"loaded\":true,\"hook_mask\":");
		out_u64(mask);
		out_str("}\n");
		out_flush(1);
		return 0;
	}
	out_str("{\"loaded\":false}\n");
	out_flush(1);
	return 1;
}

static int cmd_status(void)
{
	struct fv_status_info st;
	uint32_t out_len = 0;
	int32_t rc = 0;
	const char *bname;
	int err;

	memset(&st, 0, sizeof(st));
	err = fv_ctl_invoke(FV_CMD_GET_STATUS, 0, &st, sizeof(st), &out_len, &rc);
	if (err != 0) {
		out_str("{\"loaded\":false}\n");
		out_flush(1);
		return 1;
	}

	if (st.backend == FV_BACKEND_KSHUNT)
		bname = "kshunt";
	else if (st.backend == FV_BACKEND_RAW_VENEER)
		bname = "raw-veneer";
	else if (st.backend == FV_BACKEND_RAW_DIRECT)
		bname = "raw-direct";
	else
		bname = "none";

	out_str("{\"loaded\":true,\"proto\":");
	out_u64(st.proto_version);
	out_str(",\"backend\":\"");
	out_str(bname);
	out_str("\",\"hook_mask\":");
	out_u64(st.hook_mask);
	out_str(",\"enabled\":");
	out_str((st.flags & FV_FLAG_ENABLED) ? "true" : "false");
	out_str(",\"flags\":");
	out_u64(st.flags);
	out_str(",\"generation\":");
	out_u64(st.generation);
	out_str(",\"rule_count\":");
	out_u64(st.rule_count);
	out_str(",\"entry_count\":");
	out_u64(st.entry_count);
	out_str(",\"patched_callsites\":");
	out_u64(st.patched_callsites);
	out_str(",\"veneer_slots\":");
	out_u64(st.veneer_slots);
	out_str(",\"blob_size\":");
	out_u64(st.blob_size);
	out_str(",\"hits\":{\"lookup\":");
	out_u64(st.hits_lookup);
	out_str(",\"open\":");
	out_u64(st.hits_open);
	out_str(",\"readdir\":");
	out_u64(st.hits_readdir);
	out_str(",\"mutation\":");
	out_u64(st.hits_mutation);
	out_str(",\"unicode_guard\":");
	out_u64(st.hits_unicode_guard);
	out_str("}}\n");
	out_flush(1);
	return 0;
}

static void dump_entry_array(const struct fv_policy_view *v, uint32_t off, uint32_t cnt)
{
	uint32_t i;

	out_char('[');
	for (i = 0; i < cnt; i++) {
		const struct fv_path_entry *e = &v->entries[off + i];
		if (i > 0)
			out_char(',');
		out_json_escaped(v->strtab + e->str_off, e->str_len);
	}
	out_char(']');
}

static int cmd_dump(void)
{
	uint32_t out_len = 0;
	int32_t rc = 0;
	struct fv_policy_view v;
	uint32_t i;
	int err = fv_ctl_invoke(FV_CMD_GET_POLICY, 0, g_blob_buf, sizeof(g_blob_buf), &out_len, &rc);

	if (err != 0 || fv_policy_init_view(&v, g_blob_buf, out_len) != 0) {
		out_str("{\"ok\":false}\n");
		out_flush(1);
		return 1;
	}

	out_str("{\"ok\":true,\"generation\":");
	out_u64(v.hdr->generation);
	out_str(",\"flags\":");
	out_u64(v.hdr->flags);
	out_str(",\"enabled\":");
	out_str((v.hdr->flags & FV_FLAG_ENABLED) ? "true" : "false");
	out_str(",\"hide_all_root\":");
	out_str((v.hdr->flags & FV_FLAG_HIDE_ALL_ROOT) ? "true" : "false");
	out_str(",\"hide_all_public\":");
	out_str((v.hdr->flags & FV_FLAG_HIDE_ALL_PUBLIC) ? "true" : "false");
	out_str(",\"unicode_android_guard\":");
	out_str((v.hdr->flags & FV_FLAG_UNICODE_ANDROID_GUARD) ? "true" : "false");
	out_str(",\"mutation_guard\":");
	out_str((v.hdr->flags & FV_FLAG_MUTATION_GUARD) ? "true" : "false");
	out_str(",\"timing_mask\":");
	out_str((v.hdr->flags & FV_FLAG_TIMING_MASK) ? "true" : "false");
	out_str(",\"global_targets\":");
	dump_entry_array(&v, v.hdr->global_targets_off, v.hdr->global_targets_cnt);
	out_str(",\"root_exemptions\":");
	dump_entry_array(&v, v.hdr->root_exempt_off, v.hdr->root_exempt_cnt);
	out_str(",\"public_exemptions\":");
	dump_entry_array(&v, v.hdr->public_exempt_off, v.hdr->public_exempt_cnt);
	out_str(",\"rules\":[");
	for (i = 0; i < v.hdr->rule_count; i++) {
		const struct fv_uid_rule_desc *r = &v.rules[i];
		if (i > 0)
			out_char(',');
		out_str("{\"uid\":");
		out_u64(r->uid);
		out_str(",\"flags\":");
		out_u64(r->flags);
		out_str(",\"inherit_global\":");
		out_str((r->flags & FV_UID_FLAG_INHERIT_GLOBAL) ? "true" : "false");
		out_str(",\"targets\":");
		dump_entry_array(&v, r->targets_off, r->targets_cnt);
		out_char('}');
	}
	out_str("]}\n");
	out_flush(1);
	return 0;
}

static char g_file_buf[FV_BUILD_MAX_FILE];

static int cmd_apply(const char *path)
{
	long fd;
	size_t total = 0;
	uint32_t blob_sz = 0;
	int err;

	fd = sc4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
	if (fd < 0) {
		out_str("{\"ok\":false,\"error\":\"open_failed\"}\n");
		out_flush(1);
		return 1;
	}

	while (total < sizeof(g_file_buf)) {
		long n = sc3(SYS_read, fd, (long)(g_file_buf + total),
			     (long)(sizeof(g_file_buf) - total));
		if (n == -4) /* -EINTR */
			continue;
		if (n < 0) {
			sc1(SYS_close, fd);
			out_str("{\"ok\":false,\"error\":\"read_failed\",\"code\":");
			out_i64(n);
			out_str("}\n");
			out_flush(1);
			return 1;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	if (total == sizeof(g_file_buf)) {
		char extra_byte = 0;
		long extra;

		do {
			extra = sc3(SYS_read, fd, (long)&extra_byte, 1);
		} while (extra == -4);
		if (extra > 0) {
			sc1(SYS_close, fd);
			out_str("{\"ok\":false,\"error\":\"file_too_large\",\"code\":-28}\n");
			out_flush(1);
			return 1;
		}
		if (extra < 0) {
			sc1(SYS_close, fd);
			out_str("{\"ok\":false,\"error\":\"read_failed\",\"code\":");
			out_i64(extra);
			out_str("}\n");
			out_flush(1);
			return 1;
		}
	}
	sc1(SYS_close, fd);

	err = fv_compile_ini_to_blob(g_file_buf, total, g_blob_buf, sizeof(g_blob_buf), &blob_sz);
	if (err != 0) {
		out_str("{\"ok\":false,\"error\":\"compile_failed\",\"code\":");
		out_i64(err);
		out_str("}\n");
		out_flush(1);
		return 1;
	}

	err = fv_ctl_invoke(FV_CMD_APPLY_POLICY, 0, g_blob_buf, blob_sz, NULL, NULL);
	if (err != 0) {
		out_str("{\"ok\":false,\"error\":\"kernel_apply_failed\",\"code\":");
		out_i64(err);
		out_str("}\n");
		out_flush(1);
		return 1;
	}

	out_str("{\"ok\":true,\"blob_size\":");
	out_u64(blob_sz);
	out_str(",\"rules\":");
	out_u64(g_comp.rule_cnt);
	out_str(",\"entries\":");
	out_u64(g_comp.entry_cnt);
	out_str("}\n");
	out_flush(1);
	return 0;
}

static struct fv_iso_pkg_entry g_iso_entries[FV_MAX_ISO_PKG_ENTRIES];

struct fv_iso_collect_ctx {
	struct fv_iso_pkg_entry *entries;
	uint32_t max_entries;
	uint32_t count;
};

static void fv_iso_pkg_visit(const struct ksh_pkg_info *info, void *user_ctx)
{
	struct fv_iso_collect_ctx *c = (struct fv_iso_collect_ctx *)user_ctx;
	uint32_t i;

	if (c->count >= c->max_entries)
		return;
	for (i = 0; i < c->count; i++) {
		if (c->entries[i].pkg_hash == info->pkg_hash)
			return;
	}
	c->entries[c->count].pkg_hash = info->pkg_hash;
	c->entries[c->count].app_id = info->app_id;
	c->entries[c->count].flags = 0U;
	c->count++;
}

static int cmd_sync_iso(const char *ss_tgid_str, const char *pkg_list_path)
{
	const char *path = (pkg_list_path && pkg_list_path[0]) ?
		pkg_list_path : "/data/system/packages.list";
	uint32_t ss_tgid = 0;
	long fd;
	size_t total = 0;
	struct fv_iso_collect_ctx ctx;
	int err_map = 0;
	int err_tgid = 0;

	if (ss_tgid_str && ss_tgid_str[0])
		(void)parse_u32(ss_tgid_str, strlen(ss_tgid_str), &ss_tgid);

	ctx.entries = g_iso_entries;
	ctx.max_entries = FV_MAX_ISO_PKG_ENTRIES;
	ctx.count = 0;

	fd = sc4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
	if (fd >= 0) {
		while (total < sizeof(g_blob_buf)) {
			long n = sc3(SYS_read, fd, (long)(g_blob_buf + total),
				     (long)(sizeof(g_blob_buf) - total));
			if (n == -4)
				continue;
			if (n <= 0)
				break;
			total += (size_t)n;
		}
		sc1(SYS_close, fd);
		(void)ksh_parse_packages_list_buf((const char *)g_blob_buf, total,
						  fv_iso_pkg_visit, &ctx);
	}

	if (ctx.count > 0) {
		err_map = fv_ctl_invoke(FV_CMD_SET_ISO_PKG_MAP, 0,
					g_iso_entries,
					ctx.count * (uint32_t)sizeof(struct fv_iso_pkg_entry),
					NULL, NULL);
	}
	if (ss_tgid > 0) {
		err_tgid = fv_ctl_invoke(FV_CMD_SET_ISO_SS_TGID, ss_tgid,
					 NULL, 0, NULL, NULL);
	}

	if (err_map != 0 || err_tgid != 0) {
		out_str("{\"ok\":false,\"map_err\":");
		out_i64(err_map);
		out_str(",\"tgid_err\":");
		out_i64(err_tgid);
		out_str("}\n");
		out_flush(1);
		return 1;
	}

	out_str("{\"ok\":true,\"pkg_map_count\":");
	out_u64(ctx.count);
	out_str(",\"ss_tgid\":");
	out_u64(ss_tgid);
	out_str("}\n");
	out_flush(1);
	return 0;
}

static int cmd_simple(uint32_t cmd, uint32_t arg0)
{
	int err = fv_ctl_invoke(cmd, arg0, NULL, 0, NULL, NULL);

	if (err == 0) {
		out_str("{\"ok\":true}\n");
		out_flush(1);
		return 0;
	}
	out_str("{\"ok\":false,\"code\":");
	out_i64(err);
	out_str("}\n");
	out_flush(1);
	return 1;
}

/* =========================================================================
 * Per-UID Filesystem Probe Runner (impersonates target UID cleanly!)
 * ========================================================================= */

static int cmd_probe(int argc, char **argv)
{
	const char *op;
	uint32_t uid = 0;
	const char *p1;
	const char *p2 = NULL;
	long r;

	if (argc < 5) {
		out_str("usage: fvctl probe <stat|access|list|open|create|mkdir|rmdir|unlink|rename> <uid> <path> [path2]\n");
		out_flush(1);
		return 2;
	}
	op = argv[2];
	if (!parse_u32(argv[3], strlen(argv[3]), &uid)) {
		out_str("error: invalid uid\n");
		out_flush(1);
		return 2;
	}
	p1 = argv[4];
	if (argc >= 6)
		p2 = argv[5];

	if (uid != 0) {
		/* Include Android sdcard_rw (1015) / everybody (9997) / ext_data_rw (1078) /
		 * ext_obb_rw (1079) so standard FUSE read probes reflect real app permissions */
		uint32_t groups[5] = { uid, 1015U, 9997U, 1078U, 1079U };
		(void)sc2(SYS_setgroups, 5, (long)groups);
		if (sc3(SYS_setresgid, uid, uid, uid) < 0 ||
		    sc3(SYS_setresuid, uid, uid, uid) < 0) {
			out_str("error: failed to drop uid/gid\n");
			out_flush(1);
			return 1;
		}
	}

	out_str("[uid=");
	out_u64(uid);
	out_str("] ");
	out_str(op);
	out_str(" ");
	out_str(p1);
	if (p2) {
		out_str(" -> ");
		out_str(p2);
	}
	out_str("\n");

	if (strcmp(op, "stat") == 0) {
		struct linux_stat_arm64 st;
		memset(&st, 0, sizeof(st));
		r = sc4(SYS_newfstatat, AT_FDCWD, (long)p1, (long)&st, AT_SYMLINK_NOFOLLOW);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			out_str("RESULT: OK ino=");
			out_u64(st.st_ino);
			out_str(" mode=0");
			out_oct(st.st_mode);
			out_str(" nlink=");
			out_u64(st.st_nlink);
			out_str(" uid=");
			out_u64(st.st_uid);
			out_str(" size=");
			out_i64(st.st_size);
			out_str("\n");
		}
	} else if (strcmp(op, "access") == 0) {
		r = sc4(SYS_faccessat, AT_FDCWD, (long)p1, 0, 0);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			out_str("RESULT: OK (accessible)\n");
		}
	} else if (strcmp(op, "open") == 0) {
		r = sc4(SYS_openat, AT_FDCWD, (long)p1, O_RDONLY, 0);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			sc1(SYS_close, r);
			out_str("RESULT: OK (opened O_RDONLY)\n");
		}
	} else if (strcmp(op, "create") == 0) {
		r = sc4(SYS_openat, AT_FDCWD, (long)p1, O_CREAT | O_EXCL | O_WRONLY, 0644);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			sc1(SYS_close, r);
			out_str("RESULT: OK (created)\n");
		}
	} else if (strcmp(op, "mkdir") == 0) {
		r = sc3(SYS_mkdirat, AT_FDCWD, (long)p1, 0755);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			out_str("RESULT: OK (mkdir succeeded)\n");
		}
	} else if (strcmp(op, "rmdir") == 0) {
		r = sc3(SYS_unlinkat, AT_FDCWD, (long)p1, AT_REMOVEDIR);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			out_str("RESULT: OK (rmdir succeeded)\n");
		}
	} else if (strcmp(op, "unlink") == 0) {
		r = sc3(SYS_unlinkat, AT_FDCWD, (long)p1, 0);
		if (r < 0) {
			int e = (int)(-r);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			out_str("RESULT: OK (unlink succeeded)\n");
		}
	} else if (strcmp(op, "rename") == 0) {
		if (!p2) {
			out_str("RESULT: FAIL missing destination path2\n");
		} else {
			r = sc5(SYS_renameat2, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, 0);
			if (r < 0) {
				int e = (int)(-r);
				out_str("RESULT: FAIL errno=");
				out_u64((uint64_t)e);
				out_str(" (");
				out_str(errno_name(e));
				out_str(")\n");
			} else {
				out_str("RESULT: OK (rename succeeded)\n");
			}
		}
	} else if (strcmp(op, "list") == 0) {
		long fd = sc4(SYS_openat, AT_FDCWD, (long)p1, O_RDONLY | O_DIRECTORY, 0);
		if (fd < 0) {
			int e = (int)(-fd);
			out_str("RESULT: FAIL errno=");
			out_u64((uint64_t)e);
			out_str(" (");
			out_str(errno_name(e));
			out_str(")\n");
		} else {
			static char dbuf[8192];
			uint32_t count = 0;

			out_str("RESULT: OK entries:\n");
			for (;;) {
				long nread = sc3(SYS_getdents64, fd, (long)dbuf, sizeof(dbuf));
				long bpos = 0;

				if (nread <= 0)
					break;
				while (bpos < nread) {
					struct linux_dirent64 *d = (struct linux_dirent64 *)(dbuf + bpos);
					if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0) {
						out_str(d->d_type == 4 ? "  [DIR] " :
							d->d_type == 8 ? "  [REG] " :
							d->d_type == 10 ? "  [LNK] " : "  [OTH] ");
						out_str(d->d_name);
						out_char('\n');
						count++;
					}
					if (d->d_reclen == 0)
						break;
					bpos += d->d_reclen;
				}
			}
			sc1(SYS_close, fd);
			out_str("TOTAL: ");
			out_u64(count);
			out_str("\n");
		}
	} else {
		out_str("RESULT: FAIL unknown probe op\n");
	}

	out_flush(1);
	return 0;
}

static int fv_main(int argc, char **argv)
{
	if (argc < 2) {
		out_str("fvctl <ping|status|dump|enable|disable|clear|reset-stats|apply <file>|sync-iso [ss_tgid] [pkg_list]|probe ...>\n");
		out_flush(1);
		return 2;
	}

	if (strcmp(argv[1], "ping") == 0)
		return cmd_ping();
	if (strcmp(argv[1], "status") == 0)
		return cmd_status();
	if (strcmp(argv[1], "dump") == 0)
		return cmd_dump();
	if (strcmp(argv[1], "enable") == 0)
		return cmd_simple(FV_CMD_SET_ENABLED, 1);
	if (strcmp(argv[1], "disable") == 0)
		return cmd_simple(FV_CMD_SET_ENABLED, 0);
	if (strcmp(argv[1], "clear") == 0)
		return cmd_simple(FV_CMD_CLEAR_POLICY, 0);
	if (strcmp(argv[1], "reset-stats") == 0)
		return cmd_simple(FV_CMD_RESET_STATS, 0);
	if (strcmp(argv[1], "apply") == 0 && argc >= 3)
		return cmd_apply(argv[2]);
	if (strcmp(argv[1], "sync-iso") == 0)
		return cmd_sync_iso(argc >= 3 ? argv[2] : NULL, argc >= 4 ? argv[3] : NULL);
	if (strcmp(argv[1], "probe") == 0)
		return cmd_probe(argc, argv);

	out_str("error: unknown command\n");
	out_flush(1);
	return 2;
}

void _start_c(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)&sp[1];
	int rc = fv_main(argc, argv);
	sc1(SYS_exit_group, rc);
	__builtin_unreachable();
}

__asm__ (
	"\n .text"
	"\n .global _start"
	"\n _start:"
	"\n mov x0, sp"
	"\n b _start_c"
);

#endif /* !FVCTL_HOST_TEST */
