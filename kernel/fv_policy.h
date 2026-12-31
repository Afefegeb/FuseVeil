// SPDX-License-Identifier: GPL-2.0-only
/*
 * Immutable RCU-published storage visibility policy matcher.
 * Shared between kernel module and host unit tests.
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 * Policy model inspired by XiaoTong6666/FuseHide (Apache-2.0).
 */

#ifndef _FV_POLICY_H
#define _FV_POLICY_H

#ifdef __KERNEL__
#include "kernel.h"
#include "../include/fuseveil_uapi.h"
#elif defined(FV_FREESTANDING)
#include "../include/fuseveil_uapi.h"
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include "../include/fuseveil_uapi.h"
#endif

#include "fv_unicode.h"

enum fv_match_result {
	FV_MATCH_NONE = 0,
	FV_MATCH_EXACT = 1,         /* exact configured target (e.g. "MT2" or "Download/private") */
	FV_MATCH_DESCENDANT = 2,    /* path inside hidden target (e.g. "MT2/foo") */
	FV_MATCH_UNICODE_GUARD = 3, /* Default_Ignorable spoofing inside Android/{data,obb} */
};

struct fv_policy_view {
	const struct fv_policy_blob_hdr *hdr;
	const struct fv_uid_rule_desc *rules;
	const struct fv_path_entry *entries;
	const char *strtab;
	uint32_t blob_size;
};

static inline int fv_policy_init_view(struct fv_policy_view *view,
				      const void *blob, uint32_t size)
{
	const struct fv_policy_blob_hdr *hdr;
	uint64_t rules_bytes, entries_bytes, off_rules, off_entries, off_strtab, total_need;
	uint32_t i;

	if (!view || !blob || size < sizeof(*hdr) || size > FV_MAX_BLOB_SIZE)
		return -EINVAL;

	hdr = (const struct fv_policy_blob_hdr *)blob;
	if (hdr->magic != FV_BLOB_MAGIC || hdr->version != FV_BLOB_VERSION)
		return -EINVAL;
	if (hdr->total_size != size)
		return -EINVAL;
	if (hdr->rule_count > FV_MAX_RULES || hdr->entry_count > FV_MAX_ENTRIES)
		return -EINVAL;

	rules_bytes = (uint64_t)hdr->rule_count * sizeof(struct fv_uid_rule_desc);
	entries_bytes = (uint64_t)hdr->entry_count * sizeof(struct fv_path_entry);
	off_rules = sizeof(*hdr);
	off_entries = off_rules + rules_bytes;
	off_strtab = off_entries + entries_bytes;
	total_need = off_strtab + (uint64_t)hdr->strtab_size;
	if (total_need > size)
		return -EINVAL;

	view->hdr = hdr;
	view->rules = (const struct fv_uid_rule_desc *)((const uint8_t *)blob + off_rules);
	view->entries = (const struct fv_path_entry *)((const uint8_t *)blob + off_entries);
	view->strtab = (const char *)((const uint8_t *)blob + off_strtab);
	view->blob_size = size;

	/* Validate global ranges */
	if ((uint64_t)hdr->global_targets_off + hdr->global_targets_cnt > hdr->entry_count)
		return -EINVAL;
	if ((uint64_t)hdr->root_exempt_off + hdr->root_exempt_cnt > hdr->entry_count)
		return -EINVAL;
	if ((uint64_t)hdr->public_exempt_off + hdr->public_exempt_cnt > hdr->entry_count)
		return -EINVAL;

	/* Validate rules are strictly sorted ascending by uid (enables O(log N) lookup) */
	for (i = 0; i < hdr->rule_count; i++) {
		const struct fv_uid_rule_desc *r = &view->rules[i];

		if (i > 0 && r->uid <= view->rules[i - 1].uid)
			return -EINVAL;
		if ((uint64_t)r->targets_off + r->targets_cnt > hdr->entry_count)
			return -EINVAL;
	}

	/* Validate all path entries and string table bounds */
	for (i = 0; i < hdr->entry_count; i++) {
		const struct fv_path_entry *e = &view->entries[i];
		const char *s;

		if (e->str_len == 0 || e->str_len >= FV_MAX_PATH_LEN)
			return -EINVAL;
		if ((uint64_t)e->str_off + e->str_len + 1U > hdr->strtab_size)
			return -EINVAL;
		s = view->strtab + e->str_off;
		if (s[e->str_len] != '\0')
			return -EINVAL;
		if (e->hash != fv_fnv1a_32(s, e->str_len))
			return -EINVAL;
	}

	return 0;
}

static inline const struct fv_uid_rule_desc *
fv_bsearch_uid(const struct fv_policy_view *pol, uint32_t target_uid)
{
	uint32_t lo = 0;
	uint32_t hi = pol->hdr->rule_count;

	while (lo < hi) {
		uint32_t mid = lo + ((hi - lo) >> 1);
		uint32_t u = pol->rules[mid].uid;

		if (u == target_uid)
			return &pol->rules[mid];
		if (u < target_uid)
			lo = mid + 1U;
		else
			hi = mid;
	}
	return NULL;
}

static inline const struct fv_uid_rule_desc *
fv_policy_find_rule(const struct fv_policy_view *pol, uint32_t uid)
{
	const struct fv_uid_rule_desc *r;
	uint32_t appid;

	if (!pol || !pol->hdr || pol->hdr->rule_count == 0)
		return NULL;

	/* Exact UID match first (covers user 0 and explicit multi-user UIDs) */
	r = fv_bsearch_uid(pol, uid);
	if (r)
		return r;

	/* Cross-user appId match (work profile / dual-app clone: uid % 100000) */
	appid = uid % FV_AID_USER_OFFSET;
	if (appid != uid) {
		r = fv_bsearch_uid(pol, appid);
		if (r && (r->flags & FV_UID_FLAG_MATCH_APPID))
			return r;
	}

	return NULL;
}

static inline bool fv_entry_list_contains_exact(const struct fv_policy_view *pol,
						uint32_t off, uint32_t cnt,
						const char *s, uint32_t len, uint32_t hash)
{
	uint32_t i;

	for (i = 0; i < cnt; i++) {
		const struct fv_path_entry *e = &pol->entries[off + i];

		if (e->str_len == len && e->hash == hash &&
		    memcmp(pol->strtab + e->str_off, s, len) == 0)
			return true;
	}
	return false;
}

static inline enum fv_match_result
fv_match_entry_range(const struct fv_policy_view *pol,
		     uint32_t off, uint32_t cnt,
		     const char *canon, uint32_t canon_len,
		     const char *first, uint32_t first_len, uint32_t first_hash,
		     bool has_slash)
{
	uint32_t i;

	for (i = 0; i < cnt; i++) {
		const struct fv_path_entry *e = &pol->entries[off + i];
		const char *es = pol->strtab + e->str_off;

		if (e->kind == FV_ENTRY_ROOT_NAME) {
			if (e->str_len == first_len && e->hash == first_hash &&
			    memcmp(es, first, first_len) == 0)
				return has_slash ? FV_MATCH_DESCENDANT : FV_MATCH_EXACT;
		} else if (e->kind == FV_ENTRY_REL_PATH) {
			if (canon_len == e->str_len && memcmp(canon, es, e->str_len) == 0)
				return FV_MATCH_EXACT;
			if (canon_len > e->str_len && canon[e->str_len] == '/' &&
			    memcmp(canon, es, e->str_len) == 0)
				return FV_MATCH_DESCENDANT;
		}
	}
	return FV_MATCH_NONE;
}

static inline bool fv_is_android_data_or_obb(const char *canon, size_t len)
{
	if (len >= 12 && memcmp(canon, "android/data", 12) == 0 &&
	    (len == 12 || canon[12] == '/'))
		return true;
	if (len >= 11 && memcmp(canon, "android/obb", 11) == 0 &&
	    (len == 11 || canon[11] == '/'))
		return true;
	return false;
}

/*
 * Evaluate whether `rel_path` (relative to primary or public storage root)
 * should be hidden for `uid`.
 */
static inline enum fv_match_result
fv_policy_match_relpath(const struct fv_policy_view *pol,
			uint32_t uid, bool is_public,
			const char *rel_path, size_t rel_len)
{
	char canon[FV_MAX_PATH_LEN];
	size_t canon_len;
	bool had_ignorable = false;
	bool strip_ign, casefold;
	const struct fv_uid_rule_desc *rule;
	const char *slash;
	uint32_t first_len, first_hash;
	bool has_slash;
	bool hide_all;
	enum fv_match_result res;
	uint32_t flags;

	if (!pol || !pol->hdr)
		return FV_MATCH_NONE;

	flags = pol->hdr->flags;
	if (!(flags & FV_FLAG_ENABLED))
		return FV_MATCH_NONE;

	/* Never hide the storage root directory itself */
	if (!rel_path || rel_len == 0)
		return FV_MATCH_NONE;

	strip_ign = (flags & FV_FLAG_STRIP_IGNORABLES) != 0;
	casefold = (flags & FV_FLAG_CASEFOLD_MATCH) != 0;

	canon_len = fv_canonicalize_str(rel_path, rel_len, canon, sizeof(canon),
					strip_ign, casefold, true, &had_ignorable);
	if (canon_len == (size_t)-1 || canon_len == 0)
		return FV_MATCH_NONE;

	/*
	 * Built-in Android/data & Android/obb Unicode Default_Ignorable guard:
	 * blocks MediaProvider/casefold spoofing (e.g. And\u200droid/data/...)
	 * for all unprivileged app UIDs >= 10000 when enabled.
	 */
	if ((flags & FV_FLAG_UNICODE_ANDROID_GUARD) &&
	    !is_public && had_ignorable && uid >= FV_AID_APP_START) {
		if (fv_is_android_data_or_obb(canon, canon_len))
			return FV_MATCH_UNICODE_GUARD;
	}

	rule = fv_policy_find_rule(pol, uid);
	if (!rule)
		return FV_MATCH_NONE;

	slash = (const char *)memchr(canon, '/', canon_len);
	has_slash = (slash != NULL);
	first_len = has_slash ? (uint32_t)(slash - canon) : (uint32_t)canon_len;
	first_hash = fv_fnv1a_32(canon, first_len);

	/* 1. Hide-all first-level entries mode (with exemptions) */
	if (!is_public) {
		hide_all = ((rule->flags & FV_UID_FLAG_HIDE_ALL_ROOT) != 0) ||
			   (((rule->flags & FV_UID_FLAG_INHERIT_GLOBAL) != 0) &&
			    ((flags & FV_FLAG_HIDE_ALL_ROOT) != 0));
	} else {
		hide_all = ((rule->flags & FV_UID_FLAG_HIDE_ALL_PUBLIC) != 0) ||
			   (((rule->flags & FV_UID_FLAG_INHERIT_GLOBAL) != 0) &&
			    ((flags & FV_FLAG_HIDE_ALL_PUBLIC) != 0));
	}

	if (hide_all) {
		uint32_t ex_off = is_public ? pol->hdr->public_exempt_off : pol->hdr->root_exempt_off;
		uint32_t ex_cnt = is_public ? pol->hdr->public_exempt_cnt : pol->hdr->root_exempt_cnt;

		if (!fv_entry_list_contains_exact(pol, ex_off, ex_cnt,
						  canon, first_len, first_hash))
			return has_slash ? FV_MATCH_DESCENDANT : FV_MATCH_EXACT;
	}

	/* 2. Per-app specific targets */
	if (rule->targets_cnt > 0) {
		res = fv_match_entry_range(pol, rule->targets_off, rule->targets_cnt,
					   canon, (uint32_t)canon_len,
					   canon, first_len, first_hash, has_slash);
		if (res != FV_MATCH_NONE)
			return res;
	}

	/* 3. Inherited global targets */
	if ((rule->flags & FV_UID_FLAG_INHERIT_GLOBAL) && pol->hdr->global_targets_cnt > 0) {
		res = fv_match_entry_range(pol, pol->hdr->global_targets_off,
					   pol->hdr->global_targets_cnt,
					   canon, (uint32_t)canon_len,
					   canon, first_len, first_hash, has_slash);
		if (res != FV_MATCH_NONE)
			return res;
	}

	return FV_MATCH_NONE;
}

/*
 * Evaluate an absolute path (e.g. from d_path()).
 */
static inline enum fv_match_result
fv_policy_match_abspath(const struct fv_policy_view *pol, uint32_t uid,
			const char *abs_path, size_t abs_len)
{
	bool is_public = false;
	const char *rel = NULL;
	size_t rel_len = 0;

	if (!fv_extract_storage_root(abs_path, abs_len, &is_public, &rel, &rel_len))
		return FV_MATCH_NONE;
	return fv_policy_match_relpath(pol, uid, is_public, rel, rel_len);
}

/*
 * Fast dirent matcher for iterate_dir(): given parent's relative path inside
 * the storage root and a raw dirent `name`, returns true if entry must be hidden.
 */
static inline bool
fv_policy_should_hide_dirent(const struct fv_policy_view *pol,
			     uint32_t uid, bool is_public,
			     const char *parent_rel, size_t parent_len,
			     const char *name, size_t name_len)
{
	char joined[FV_MAX_PATH_LEN];
	size_t total;

	if (!name || name_len == 0)
		return false;
	if ((name_len == 1 && name[0] == '.') ||
	    (name_len == 2 && name[0] == '.' && name[1] == '.'))
		return false;

	if (parent_len == 0)
		return fv_policy_match_relpath(pol, uid, is_public, name, name_len) != FV_MATCH_NONE;

	if (parent_len + 1 + name_len >= sizeof(joined))
		return false;

	memcpy(joined, parent_rel, parent_len);
	joined[parent_len] = '/';
	memcpy(joined + parent_len + 1, name, name_len);
	total = parent_len + 1 + name_len;
	joined[total] = '\0';

	return fv_policy_match_relpath(pol, uid, is_public, joined, total) != FV_MATCH_NONE;
}

#endif /* _FV_POLICY_H */
