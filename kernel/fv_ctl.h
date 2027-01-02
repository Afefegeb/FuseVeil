// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil RCU policy store and root-only control protocol handler.
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 */

#ifndef _FV_CTL_H
#define _FV_CTL_H

#include "kernel.h"
#include "../core/include/kshunt_abi.h"
#include "../include/fuseveil_uapi.h"
#include "fv_policy.h"

static const struct ksh_hub_api *fv_ksh_api;
static bool fv_iso_acquired;

struct fv_policy_rcu {
	struct rcu_head rcu;
	struct fv_policy_view view;
	void *blob;
};

static struct fv_policy_rcu __rcu *fv_active_policy;
static DEFINE_MUTEX(fv_ctl_mutex);

static atomic_t fv_policy_generation = ATOMIC_INIT(0);
static atomic64_t fv_stat_lookup = ATOMIC64_INIT(0);
static atomic64_t fv_stat_open = ATOMIC64_INIT(0);
static atomic64_t fv_stat_readdir = ATOMIC64_INIT(0);
static atomic64_t fv_stat_mutation = ATOMIC64_INIT(0);
static atomic64_t fv_stat_unicode_guard = ATOMIC64_INIT(0);

static uint32_t fv_backend_type = FV_BACKEND_NONE;
static uint32_t fv_active_hook_mask = 0;
static uint32_t fv_total_patched_callsites = 0;
static u64 fv_boot_salt = 0;

static void fv_policy_free_rcu(struct rcu_head *head)
{
	struct fv_policy_rcu *pol = container_of(head, struct fv_policy_rcu, rcu);

	kvfree(pol->blob);
	kfree(pol);
}

static struct fv_policy_rcu *fv_policy_alloc_from_blob(const void *src, uint32_t size,
						       uint32_t gen)
{
	struct fv_policy_rcu *pol;
	struct fv_policy_blob_hdr *hdr;
	void *buf;
	int err;

	if (!src || size < sizeof(*hdr) || size > FV_MAX_BLOB_SIZE)
		return ERR_PTR(-EINVAL);

	pol = kzalloc(sizeof(*pol), GFP_KERNEL);
	if (!pol)
		return ERR_PTR(-ENOMEM);

	buf = kvmalloc(size, GFP_KERNEL);
	if (!buf) {
		kfree(pol);
		return ERR_PTR(-ENOMEM);
	}

	memcpy(buf, src, size);
	hdr = (struct fv_policy_blob_hdr *)buf;
	hdr->generation = gen;

	err = fv_policy_init_view(&pol->view, buf, size);
	if (err) {
		kvfree(buf);
		kfree(pol);
		return ERR_PTR(err);
	}

	pol->blob = buf;
	return pol;
}

static void fv_policy_swap_locked(struct fv_policy_rcu *new_pol)
{
	struct fv_policy_rcu *old_pol;

	old_pol = rcu_dereference_protected(fv_active_policy,
					    lockdep_is_held(&fv_ctl_mutex));
	rcu_assign_pointer(fv_active_policy, new_pol);
	if (old_pol)
		call_rcu(&old_pol->rcu, fv_policy_free_rcu);
}

static int fv_policy_install_default(void)
{
	struct fv_policy_blob_hdr hdr;
	struct fv_policy_rcu *pol;

	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = FV_BLOB_MAGIC;
	hdr.version = FV_BLOB_VERSION;
	hdr.total_size = sizeof(hdr);
	hdr.flags = FV_DEFAULT_FLAGS;
	hdr.generation = (uint32_t)atomic_inc_return(&fv_policy_generation);

	pol = fv_policy_alloc_from_blob(&hdr, sizeof(hdr), hdr.generation);
	if (IS_ERR(pol))
		return PTR_ERR(pol);

	mutex_lock(&fv_ctl_mutex);
	fv_policy_swap_locked(pol);
	mutex_unlock(&fv_ctl_mutex);
	return 0;
}

static void fv_policy_destroy_all(void)
{
	mutex_lock(&fv_ctl_mutex);
	fv_policy_swap_locked(NULL);
	mutex_unlock(&fv_ctl_mutex);
	rcu_barrier();
}

static int fv_ctl_apply_policy(const struct fv_ctl_msg *msg)
{
	void *kbuf;
	struct fv_policy_rcu *pol;
	uint32_t gen;

	if (!msg->data_ptr || msg->data_len < sizeof(struct fv_policy_blob_hdr) ||
	    msg->data_len > FV_MAX_BLOB_SIZE)
		return -EINVAL;

	kbuf = kvmalloc(msg->data_len, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	if (copy_from_user(kbuf, (const void __user *)(uintptr_t)msg->data_ptr, msg->data_len)) {
		kvfree(kbuf);
		return -EFAULT;
	}

	mutex_lock(&fv_ctl_mutex);
	gen = (uint32_t)atomic_inc_return(&fv_policy_generation);
	pol = fv_policy_alloc_from_blob(kbuf, msg->data_len, gen);
	kvfree(kbuf);
	if (IS_ERR(pol)) {
		mutex_unlock(&fv_ctl_mutex);
		return PTR_ERR(pol);
	}
	fv_policy_swap_locked(pol);
	mutex_unlock(&fv_ctl_mutex);
	return 0;
}

static int fv_ctl_get_policy(struct fv_ctl_msg *msg)
{
	struct fv_policy_rcu *pol;
	void *tmp = NULL;
	uint32_t sz = 0;
	int ret = 0;

	mutex_lock(&fv_ctl_mutex);
	pol = rcu_dereference_protected(fv_active_policy,
					lockdep_is_held(&fv_ctl_mutex));
	if (pol && pol->blob && pol->view.blob_size > 0) {
		sz = pol->view.blob_size;
		if (msg->data_ptr && msg->data_len >= sz) {
			tmp = kvmalloc(sz, GFP_KERNEL);
			if (!tmp)
				ret = -ENOMEM;
			else
				memcpy(tmp, pol->blob, sz);
		} else if (msg->data_ptr) {
			ret = -ENOSPC;
		}
	}
	mutex_unlock(&fv_ctl_mutex);

	msg->out_len = sz;
	if (ret == 0 && tmp) {
		if (copy_to_user((void __user *)(uintptr_t)msg->data_ptr, tmp, sz))
			ret = -EFAULT;
	}
	kvfree(tmp);
	return ret;
}

static int fv_ctl_set_enabled(uint32_t enabled)
{
	struct fv_policy_rcu *cur, *next;
	struct fv_policy_blob_hdr *hdr;
	void *copy_buf;
	uint32_t sz, gen;
	int ret = 0;

	mutex_lock(&fv_ctl_mutex);
	cur = rcu_dereference_protected(fv_active_policy,
					lockdep_is_held(&fv_ctl_mutex));
	if (!cur || !cur->blob) {
		mutex_unlock(&fv_ctl_mutex);
		return -ENOENT;
	}

	sz = cur->view.blob_size;
	copy_buf = kvmalloc(sz, GFP_KERNEL);
	if (!copy_buf) {
		mutex_unlock(&fv_ctl_mutex);
		return -ENOMEM;
	}
	memcpy(copy_buf, cur->blob, sz);
	hdr = (struct fv_policy_blob_hdr *)copy_buf;
	if (enabled)
		hdr->flags |= FV_FLAG_ENABLED;
	else
		hdr->flags &= ~FV_FLAG_ENABLED;

	gen = (uint32_t)atomic_inc_return(&fv_policy_generation);
	next = fv_policy_alloc_from_blob(copy_buf, sz, gen);
	kvfree(copy_buf);
	if (IS_ERR(next)) {
		ret = PTR_ERR(next);
	} else {
		fv_policy_swap_locked(next);
	}
	mutex_unlock(&fv_ctl_mutex);
	return ret;
}

static int fv_ctl_get_status(struct fv_ctl_msg *msg)
{
	struct fv_status_info info;
	struct fv_policy_rcu *pol;
	struct ksh_hub_stats kstats;

	memset(&info, 0, sizeof(info));
	info.proto_version = FV_PROTO_VERSION;
	info.backend = READ_ONCE(fv_backend_type);
	info.hook_mask = READ_ONCE(fv_active_hook_mask);
	info.patched_callsites = READ_ONCE(fv_total_patched_callsites);
	memset(&kstats, 0, sizeof(kstats));
	kstats.struct_size = sizeof(kstats);
	if (fv_ksh_api && ksh_api_get_stats(fv_ksh_api, &kstats) == 0)
		info.veneer_slots = kstats.active_veneers;
	info.hits_lookup = (uint64_t)atomic64_read(&fv_stat_lookup);
	info.hits_open = (uint64_t)atomic64_read(&fv_stat_open);
	info.hits_readdir = (uint64_t)atomic64_read(&fv_stat_readdir);
	info.hits_mutation = (uint64_t)atomic64_read(&fv_stat_mutation);
	info.hits_unicode_guard = (uint64_t)atomic64_read(&fv_stat_unicode_guard);

	rcu_read_lock();
	pol = rcu_dereference(fv_active_policy);
	if (pol && pol->view.hdr) {
		info.flags = pol->view.hdr->flags;
		info.generation = pol->view.hdr->generation;
		info.rule_count = pol->view.hdr->rule_count;
		info.entry_count = pol->view.hdr->entry_count;
		info.blob_size = pol->view.blob_size;
	}
	rcu_read_unlock();

	msg->out_len = sizeof(info);
	if (!msg->data_ptr || msg->data_len < sizeof(info))
		return -ENOSPC;
	if (copy_to_user((void __user *)(uintptr_t)msg->data_ptr, &info, sizeof(info)))
		return -EFAULT;
	return 0;
}

static noinline int fv_handle_ctl_from_regs(void)
{
	struct pt_regs *regs = task_pt_regs(current);
	void __user *uptr;
	struct fv_ctl_msg msg;
	int ret = 0;

	if (!regs || !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -ENOENT;

	/* SYS_newfstatat(dfd, filename, statbuf [x2], flag) */
	uptr = (void __user *)(uintptr_t)regs->regs[2];
	if (!uptr)
		return -ENOENT;

	if (copy_from_user(&msg, uptr, sizeof(msg)))
		return -ENOENT;

	if (msg.magic != FV_CTL_MSG_MAGIC || msg.proto_ver != FV_PROTO_VERSION)
		return -ENOENT;

	msg.out_len = 0;
	switch (msg.cmd) {
	case FV_CMD_PING:
		msg.out_len = READ_ONCE(fv_active_hook_mask);
		ret = 0;
		break;
	case FV_CMD_GET_STATUS:
		ret = fv_ctl_get_status(&msg);
		break;
	case FV_CMD_APPLY_POLICY:
		ret = fv_ctl_apply_policy(&msg);
		break;
	case FV_CMD_GET_POLICY:
		ret = fv_ctl_get_policy(&msg);
		break;
	case FV_CMD_SET_ENABLED:
		ret = fv_ctl_set_enabled(msg.arg0);
		break;
	case FV_CMD_CLEAR_POLICY:
		ret = fv_policy_install_default();
		break;
	case FV_CMD_RESET_STATS:
		atomic64_set(&fv_stat_lookup, 0);
		atomic64_set(&fv_stat_open, 0);
		atomic64_set(&fv_stat_readdir, 0);
		atomic64_set(&fv_stat_mutation, 0);
		atomic64_set(&fv_stat_unicode_guard, 0);
		ret = 0;
		break;
	case FV_CMD_SET_ISO_SS_TGID:
		if (!fv_ksh_api) {
			ret = -ENODEV;
		} else {
			ret = ksh_api_iso_set_ss_tgid(fv_ksh_api, msg.arg0);
		}
		break;
	case FV_CMD_SET_ISO_PKG_MAP:
		if (!fv_ksh_api) {
			ret = -ENODEV;
		} else if (msg.data_len == 0) {
			ret = ksh_api_iso_set_pkg_map(fv_ksh_api, NULL, 0);
		} else if (!msg.data_ptr ||
			   (msg.data_len % sizeof(struct ksh_iso_pkg_entry)) != 0 ||
			   (msg.data_len / sizeof(struct ksh_iso_pkg_entry)) > FV_MAX_ISO_PKG_ENTRIES) {
			ret = -EINVAL;
		} else {
			u32 cnt = msg.data_len / (u32)sizeof(struct ksh_iso_pkg_entry);
			struct ksh_iso_pkg_entry *kentries = kvmalloc(msg.data_len, GFP_KERNEL);

			if (!kentries) {
				ret = -ENOMEM;
			} else if (copy_from_user(kentries,
						  (const void __user *)(uintptr_t)msg.data_ptr,
						  msg.data_len)) {
				kvfree(kentries);
				ret = -EFAULT;
			} else {
				ret = ksh_api_iso_set_pkg_map(fv_ksh_api, kentries, cnt);
				kvfree(kentries);
			}
		}
		break;
	default:
		ret = -EOPNOTSUPP;
		break;
	}

	msg.ret_code = ret;
	msg.reply_magic = (ret == 0) ? FV_CTL_ACK_MAGIC : FV_CTL_NACK_MAGIC;
	if (copy_to_user(uptr, &msg, sizeof(msg)))
		return -EFAULT;

	/*
	 * Always return -ENOENT to vfs_statx so sys_newfstatat does not
	 * overwrite the userspace fv_ctl_msg buffer with struct stat.
	 */
	return -ENOENT;
}

#endif /* _FV_CTL_H */
