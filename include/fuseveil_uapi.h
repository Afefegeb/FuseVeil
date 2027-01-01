/* SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0 */
/*
 * FuseVeil shared kernel <-> userspace UAPI protocol and immutable policy blob ABI.
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 * Policy model inspired by XiaoTong6666/FuseHide (Apache-2.0).
 */

#ifndef _FUSEVEIL_UAPI_H
#define _FUSEVEIL_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#elif !defined(FV_FREESTANDING)
#include <stdint.h>
#endif

#define FV_PROTO_VERSION         1U
#define FV_BLOB_VERSION          1U

/*
 * Stealth root-only control channel piggybacked on SYS_newfstatat:
 *   newfstatat(FV_CTL_DFD_MAGIC, FV_CTL_MAGIC_PATH, (void *)&msg, AT_SYMLINK_NOFOLLOW)
 *
 * - FV_CTL_DFD_MAGIC is negative and distinct from AT_FDCWD (-100), so it can
 *   never collide with any real file descriptor.
 * - FV_CTL_MAGIC_PATH starts with "/\x01" so no real filesystem path matches.
 * - Only EUID 0 (root) requests with valid magic are handled; all others pass
 *   through untouched and fail naturally with -ENOENT.
 */
#define FV_CTL_DFD_MAGIC         (-0x39A9BCAC) /* 0xC6564354 as signed int */
#define FV_CTL_MAGIC_PATH        "/\x01" "fvctl"
#define FV_CTL_MAGIC_PATH_LEN    7U
#define FV_CTL_MSG_MAGIC         0x46564354U   /* 'FVCT' */
#define FV_CTL_ACK_MAGIC         0xA55AF601U
#define FV_CTL_NACK_MAGIC        0xDEAD0BADU

#define FV_BLOB_MAGIC            0x46565042U   /* 'FVPB' */
#define FV_MAX_BLOB_SIZE         (256U * 1024U)
#define FV_MAX_RULES             4096U
#define FV_MAX_ENTRIES           8192U
#define FV_MAX_PATH_LEN          512U

/* Control commands */
#define FV_CMD_PING              0U
#define FV_CMD_GET_STATUS        1U
#define FV_CMD_APPLY_POLICY      2U
#define FV_CMD_GET_POLICY        3U
#define FV_CMD_SET_ENABLED       4U
#define FV_CMD_CLEAR_POLICY      5U
#define FV_CMD_RESET_STATS       6U
#define FV_CMD_SET_ISO_SS_TGID   7U
#define FV_CMD_SET_ISO_PKG_MAP   8U

/* Patching backend identifiers */
#define FV_BACKEND_NONE          0U
#define FV_BACKEND_RAW_DIRECT    1U
#define FV_BACKEND_RAW_VENEER    2U
#define FV_BACKEND_KSHUNT        3U

/* Active hook bitmask reported in status */
#define FV_HOOK_ITERATE_DIR      (1U << 0)
#define FV_HOOK_FILENAME_LOOKUP  (1U << 1)
#define FV_HOOK_DO_FILP_OPEN     (1U << 2)
#define FV_HOOK_DO_MKDIRAT       (1U << 3)
#define FV_HOOK_DO_MKNODAT       (1U << 4)
#define FV_HOOK_DO_UNLINKAT      (1U << 5)
#define FV_HOOK_DO_RMDIR         (1U << 6)
#define FV_HOOK_DO_RENAMEAT2     (1U << 7)
#define FV_HOOK_USER_PATH_AT     (1U << 8)
#define FV_HOOK_DO_SYS_OPENAT2   (1U << 9)
#define FV_HOOK_DO_SYS_OPEN      (1U << 10)
#define FV_HOOK_VFS_GETATTR      (1U << 11)
#define FV_HOOK_PATH_OPENAT      (1U << 12)
#define FV_HOOK_VFS_GETATTR_NOSEC (1U << 13)

/* Global policy flags */
#define FV_FLAG_ENABLED                (1U << 0)
#define FV_FLAG_HIDE_ALL_ROOT          (1U << 1) /* hide all 1st-level entries on /storage/emulated/<u_id> */
#define FV_FLAG_HIDE_ALL_PUBLIC        (1U << 2) /* hide all 1st-level entries on /storage/XXXX-XXXX */
#define FV_FLAG_UNICODE_ANDROID_GUARD  (1U << 3) /* block Default_Ignorable spoofing on Android/{data,obb} */
#define FV_FLAG_CASEFOLD_MATCH         (1U << 4) /* ASCII case-insensitive match */
#define FV_FLAG_STRIP_IGNORABLES       (1U << 5) /* strip Unicode 12.1 Default_Ignorable code points */
#define FV_FLAG_MUTATION_GUARD         (1U << 6) /* guard mkdir/mknod/open(O_CREAT)/unlink/rmdir/rename */
#define FV_FLAG_TIMING_MASK            (1U << 7) /* shadow-lookup nonexistent sibling to mask FUSE timing */

#define FV_DEFAULT_FLAGS (FV_FLAG_ENABLED | \
			  FV_FLAG_UNICODE_ANDROID_GUARD | \
			  FV_FLAG_CASEFOLD_MATCH | \
			  FV_FLAG_STRIP_IGNORABLES | \
			  FV_FLAG_MUTATION_GUARD | \
			  FV_FLAG_TIMING_MASK)

/* Per-UID rule flags */
#define FV_UID_FLAG_INHERIT_GLOBAL     (1U << 0) /* apply global targets + global hide-all flags */
#define FV_UID_FLAG_MATCH_APPID        (1U << 1) /* match uid % 100000 across Android users/profiles */
#define FV_UID_FLAG_HIDE_ALL_ROOT      (1U << 2) /* force hide-all root for this UID */
#define FV_UID_FLAG_HIDE_ALL_PUBLIC    (1U << 3) /* force hide-all public volumes for this UID */

/* Path entry kinds inside fv_path_entry */
#define FV_ENTRY_ROOT_NAME       0U /* single 1st-level entry name under storage root (no '/') */
#define FV_ENTRY_REL_PATH        1U /* nested relative path under storage root (contains '/') */
#define FV_ENTRY_EXEMPT          2U /* 1st-level exemption name when hide-all is enabled */

/* Android multi-user appId range */
#define FV_AID_USER_OFFSET       100000U
#define FV_AID_APP_START         10000U
#define FV_MAX_ISO_PKG_ENTRIES   2048U

/* Binary-identical to struct ksh_iso_pkg_entry in core/include/kshunt_abi.h */
struct fv_iso_pkg_entry {
	uint64_t pkg_hash;
	uint32_t app_id;
	uint32_t flags;
};

struct fv_path_entry {
	uint32_t str_off;   /* byte offset into strtab */
	uint16_t str_len;   /* string byte length (excluding NUL) */
	uint8_t  kind;      /* FV_ENTRY_* */
	uint8_t  reserved;
	uint32_t hash;      /* FNV-1a 32-bit hash of canonical string */
};

struct fv_uid_rule_desc {
	uint32_t uid;         /* exact UID or appId (if FV_UID_FLAG_MATCH_APPID) */
	uint32_t flags;       /* FV_UID_FLAG_* */
	uint32_t targets_off; /* first index in entries[] for app-specific targets */
	uint32_t targets_cnt; /* count of app-specific targets */
};

struct fv_policy_blob_hdr {
	uint32_t magic;              /* FV_BLOB_MAGIC */
	uint32_t version;            /* FV_BLOB_VERSION */
	uint32_t total_size;         /* total blob size in bytes */
	uint32_t flags;              /* FV_FLAG_* */
	uint32_t generation;         /* monotonic generation set by kernel */
	uint32_t rule_count;         /* sorted fv_uid_rule_desc count */
	uint32_t entry_count;        /* fv_path_entry count */
	uint32_t strtab_size;        /* string table size in bytes */
	uint32_t global_targets_off; /* global root names & relative paths in entries[] */
	uint32_t global_targets_cnt;
	uint32_t root_exempt_off;    /* primary emulated root hide-all exemptions */
	uint32_t root_exempt_cnt;
	uint32_t public_exempt_off;  /* public volume hide-all exemptions */
	uint32_t public_exempt_cnt;
	uint32_t reserved[2];
};

struct fv_status_info {
	uint32_t proto_version;
	uint32_t backend;            /* FV_BACKEND_* */
	uint32_t hook_mask;          /* FV_HOOK_* */
	uint32_t flags;              /* active FV_FLAG_* */
	uint32_t generation;         /* active policy generation */
	uint32_t rule_count;         /* active UID rules */
	uint32_t entry_count;        /* active path entries */
	uint32_t patched_callsites;  /* total patched ARM64 BL/B callsites */
	uint32_t veneer_slots;       /* installed Tier-2 veneer count */
	uint32_t blob_size;          /* current applied policy blob size */
	uint64_t hits_lookup;        /* hidden filename_lookup interceptions */
	uint64_t hits_open;          /* hidden do_filp_open interceptions */
	uint64_t hits_readdir;       /* hidden dirents skipped in iterate_dir */
	uint64_t hits_mutation;      /* hidden mkdir/mknod/unlink/rmdir/rename blocks */
	uint64_t hits_unicode_guard; /* blocked Android/{data,obb} ignorable-char spoofs */
};

struct fv_ctl_msg {
	uint32_t magic;       /* FV_CTL_MSG_MAGIC */
	uint32_t proto_ver;   /* FV_PROTO_VERSION */
	uint32_t cmd;         /* FV_CMD_* */
	uint32_t arg0;        /* command-specific integer arg */
	uint64_t data_ptr;    /* userspace pointer for input or output payload */
	uint32_t data_len;    /* input byte length or output capacity */
	uint32_t out_len;     /* kernel fills actual written output bytes */
	int32_t  ret_code;    /* kernel fills 0 or -errno */
	uint32_t reply_magic; /* kernel sets FV_CTL_ACK_MAGIC on handling */
};

/* Shared FNV-1a 32-bit hash helper */
static inline uint32_t fv_fnv1a_32(const char *s, uint32_t len)
{
	uint32_t h = 2166136261U;
	uint32_t i;

	for (i = 0; i < len; i++) {
		h ^= (uint8_t)s[i];
		h *= 16777619U;
	}
	return h;
}

#endif /* _FUSEVEIL_UAPI_H */
