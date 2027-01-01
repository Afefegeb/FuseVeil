// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil kernel compatibility definitions (Linux 5.10 - 6.18, ARM64 GKI).
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 */

#ifndef _FV_KERNEL_H
#define _FV_KERNEL_H

#if (defined(__clang__) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L) || \
	(!defined(__clang__) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202000L)
#define FV_COMPILER_HAS_C23
#endif

#ifdef FV_COMPILER_HAS_C23
#define bool  __fv_bool
#define false __fv_false
#define true  __fv_true
#include <linux/types.h>
#include <linux/stddef.h>
#undef false
#undef true
#undef bool
#endif

#include <asm/current.h>
#include <asm/insn.h>
#include <asm/memory.h>
#include <asm/processor.h>
#include <asm/ptrace.h>

#include <linux/atomic.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/lockdep.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <uapi/linux/openat2.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <asm/text-patching.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <asm/patching.h>
#endif

#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC 0x65735546
#endif

#ifndef __nocfi
#define __nocfi
#endif

#ifndef __has_builtin
#define __has_builtin(x) (0)
#endif

#ifndef __has_attribute
#define __has_attribute(x) (0)
#endif

#ifndef fallthrough
#if __has_attribute(__fallthrough__) || defined(__clang__)
#define fallthrough __attribute__((__fallthrough__))
#else
#define fallthrough do { } while (0)
#endif
#endif

#if defined(__clang__)
#define fv_assume(expr) __builtin_assume(expr)
#else
#define fv_assume(expr) do { if (unlikely(!(expr))) __builtin_unreachable(); } while (0)
#endif

#if defined(__GNUC__) && !defined(__clang__)
#define FV_HOOK_NO_TAIL __attribute__((used)) noinline __attribute__((optimize("no-optimize-sibling-calls")))
#else
#define FV_HOOK_NO_TAIL __attribute__((used)) noinline __attribute__((disable_tail_calls))
#endif

/*
 * Linux 6.1 changed filldir_t from returning int (0=continue, <0=stop)
 * to returning bool (true=continue, false=stop).
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define FV_FILLDIR_RET      bool
#define FV_FILLDIR_CONT     true
#define FV_FILLDIR_STOP     false
#else
#define FV_FILLDIR_RET      int
#define FV_FILLDIR_CONT     0
#define FV_FILLDIR_STOP     (-EINVAL)
#endif

/*
 * Forward declarations for internal VFS structs not always exposed in
 * public module headers (only pointers are passed through hooks).
 */
struct open_flags;

#endif /* _FV_KERNEL_H */
