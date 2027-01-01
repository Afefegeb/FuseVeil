// SPDX-License-Identifier: GPL-2.0-only
/*
 * ARM64 single-instruction atomic B/BL branch patcher and multi-slot Tier-2
 * core .text linker alignment tail veneer (raw-veneer).
 *
 * Adapted from the sibling fgetpriority project (GPL-2.0-only).
 * - Single 4-byte atomic B/BL patch per callsite (zero Kprobe BRK side-channel).
 * - Tier-2 veneer uses pure instructions (bti c; movz/movk x16; br x16):
 *   BTI-c + XOM compatible, zero inline .quad data, zero unexported vmalloc
 *   allocator symbols, zero /proc/vmallocinfo orphan RX pages.
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 */

#ifndef _FV_ARM64_BRANCH_PATCH_H
#define _FV_ARM64_BRANCH_PATCH_H

#ifdef __KERNEL__
#include "kernel.h"
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

#define FV_BRANCH_TYPE_B        1U
#define FV_BRANCH_TYPE_BL       2U
#define FV_BRANCH_TYPE_B_OR_BL  3U

#define FV_AARCH64_NOP          0xd503201fU
#define FV_AARCH64_BTI_C        0xd503245fU
#define FV_AARCH64_BTI_MASK     0xffffff3fU
#define FV_AARCH64_BTI_VAL      0xd503241fU
#define FV_AARCH64_BR_X16       0xd61f0200U

#define FV_VENEER_INSNS         6U
#define FV_VENEER_BYTES         (FV_VENEER_INSNS * sizeof(uint32_t))
#define FV_VENEER_RELAY_OFF     24U
#define FV_VENEER_RELAY_INSNS   2U
#define FV_VENEER_SLOT_INSNS    (FV_VENEER_INSNS + FV_VENEER_RELAY_INSNS)
#define FV_VENEER_SLOT_STRIDE   32U
#define FV_MAX_VENEER_SLOTS     16U

#define FV_BL_MAX_DELTA         ((ptrdiff_t)((1L << 25) * (long)sizeof(uint32_t)))

/* Emit 4-instruction 64-bit immediate materialization into Xd (rd in 0..30). */
static inline void fv_arm64_emit_mov64(uint32_t *out, uint32_t rd, uint64_t val)
{
	rd &= 0x1fU;
	out[0] = 0xd2800000U | (((uint32_t)((val >>  0) & 0xffffU)) << 5) | rd;
	out[1] = 0xf2a00000U | (((uint32_t)((val >> 16) & 0xffffU)) << 5) | rd;
	out[2] = 0xf2c00000U | (((uint32_t)((val >> 32) & 0xffffU)) << 5) | rd;
	out[3] = 0xf2e00000U | (((uint32_t)((val >> 48) & 0xffffU)) << 5) | rd;
}

/*
 * Emit a 24-byte pure-instruction long-range veneer (BTI-c + XOM compatible):
 *   bti c
 *   movz x16, #(target & 0xffff)
 *   movk x16, #((target >> 16) & 0xffff), lsl #16
 *   movk x16, #((target >> 32) & 0xffff), lsl #32
 *   movk x16, #((target >> 48) & 0xffff), lsl #48
 *   br x16
 * Preserves x30 (LR) so BL to veneer returns directly to original caller.
 */
static inline void fv_arm64_build_veneer(uint32_t out[FV_VENEER_INSNS], uint64_t target)
{
	out[0] = FV_AARCH64_BTI_C;
	fv_arm64_emit_mov64(&out[1], 16U, target);
	out[5] = FV_AARCH64_BR_X16;
}

static inline int32_t fv_aarch64_branch_offset(uint32_t insn)
{
	int32_t imm26 = (int32_t)(insn & 0x03ffffffU);

	if (imm26 & 0x02000000)
		imm26 |= (int32_t)0xfc000000U;
	return imm26 * 4;
}

static inline bool fv_aarch64_is_b(uint32_t insn)
{
	return (insn & 0xfc000000U) == 0x14000000U;
}

static inline bool fv_aarch64_is_bl(uint32_t insn)
{
	return (insn & 0xfc000000U) == 0x94000000U;
}

static inline uint32_t fv_aarch64_encode_branch(uint64_t pc, uint64_t target, bool link)
{
	int64_t delta = (int64_t)target - (int64_t)pc;

	if ((delta & 3LL) != 0 || delta < -(1LL << 27) || delta >= (1LL << 27))
		return 0U;
	return (link ? 0x94000000U : 0x14000000U) | ((uint32_t)(delta >> 2) & 0x03ffffffU);
}

/*
 * Emit an 8-byte BTI-safe return relay at the tail of a 32B core-.text veneer slot:
 *   bti c          (valid landing pad for BR x16 from out-of-range .ko fv_orig_*)
 *   b target_addr  (direct PC-relative B clears PSTATE.BTYPE=0b00, safe even when
 *                   target_addr is a static kernel function without bti c)
 */
static inline bool fv_arm64_build_return_relay(uint32_t out[FV_VENEER_RELAY_INSNS],
					       uint64_t relay_pc, uint64_t target)
{
	uint32_t b_insn = fv_aarch64_encode_branch(relay_pc + sizeof(uint32_t), target, false);

	if (!b_insn)
		return false;
	out[0] = FV_AARCH64_BTI_C;
	out[1] = b_insn;
	return true;
}

#ifdef __KERNEL__

static noinline uintptr_t fv_unwrap_cfi_jt(uintptr_t addr)
{
	uint32_t insn = 0;

	if (!addr)
		return 0;

	if (copy_from_kernel_nofault(&insn, (void *)addr, sizeof(insn)))
		return addr;

	if (fv_aarch64_is_b(insn))
		return addr + fv_aarch64_branch_offset(insn);

	if ((insn & FV_AARCH64_BTI_MASK) == FV_AARCH64_BTI_VAL) {
		uint32_t insn2 = 0;

		if (!copy_from_kernel_nofault(&insn2, (void *)(addr + sizeof(uint32_t)), sizeof(insn2)) &&
		    fv_aarch64_is_b(insn2))
			return (addr + sizeof(uint32_t)) + fv_aarch64_branch_offset(insn2);
	}

	return addr;
}

/*
 * Check if a kernel function body [fn_addr, fn_addr + fn_sz) contains a direct
 * B or BL instruction targeting target_addr, target_alt (.cfi_jt), or an LTO
 * clone whose symbol name starts with `sym_prefix` (e.g. "putname.").
 */
static noinline bool fv_func_calls_symbol(uintptr_t fn_addr, size_t fn_sz,
					  uintptr_t target_addr, uintptr_t target_alt,
					  const char *sym_prefix)
{
	uintptr_t curr = fn_addr;
	uintptr_t end = fn_addr + fn_sz;

	if (!fn_addr || !fn_sz || !target_addr)
		return false;

	while (curr < end) {
		uint32_t insn = 0;

		if (!copy_from_kernel_nofault(&insn, (void *)curr, sizeof(insn)) &&
		    (fv_aarch64_is_b(insn) || fv_aarch64_is_bl(insn))) {
			uintptr_t dst = curr + fv_aarch64_branch_offset(insn);
			uintptr_t unwrapped = fv_unwrap_cfi_jt(dst);

			if (dst == target_addr || unwrapped == target_addr ||
			    (target_alt && (dst == target_alt || unwrapped == target_alt)))
				return true;

			if (sym_prefix) {
				char sbuf[KSYM_SYMBOL_LEN];

				if (sprint_symbol(sbuf, unwrapped) > 0 &&
				    strstarts(sbuf, sym_prefix))
					return true;
			}
		}
		curr += sizeof(uint32_t);
	}
	return false;
}

static noinline unsigned int fv_collect_ext_branches(uintptr_t start_addr, ptrdiff_t width,
						     uintptr_t exclude_addr,
						     uintptr_t *out, unsigned int max_out)
{
	uintptr_t end_addr = start_addr + width;
	uintptr_t curr = start_addr;
	unsigned int count = 0;

	while (curr < end_addr && count < max_out) {
		uint32_t insn = 0;

		if (!copy_from_kernel_nofault(&insn, (void *)curr, sizeof(insn)) &&
		    (fv_aarch64_is_b(insn) || fv_aarch64_is_bl(insn))) {
			uintptr_t dst = curr + fv_aarch64_branch_offset(insn);

			if ((dst < start_addr || dst >= end_addr) && dst != exclude_addr) {
				uintptr_t unwrapped = fv_unwrap_cfi_jt(dst);
				bool dup = false;
				unsigned int i;

				for (i = 0; i < count; i++) {
					if (out[i] == unwrapped) {
						dup = true;
						break;
					}
				}
				if (!dup && unwrapped != exclude_addr)
					out[count++] = unwrapped;
			}
		}
		curr += sizeof(uint32_t);
	}

	return count;
}

static noinline int fv_arm64_branch_patch(uintptr_t target_callsite, ptrdiff_t target_width,
					  uintptr_t symbol_addr, uintptr_t hook_addr,
					  uint8_t type, unsigned int *patched_out)
{
	uintptr_t start_addr = target_callsite;
	uintptr_t end_addr = start_addr + target_width;
	ptrdiff_t hook_to_start, hook_to_end;
	uintptr_t curr_addr = start_addr;
	unsigned int patched = 0;

	if (!target_callsite || !symbol_addr || !hook_addr)
		return -EINVAL;

	might_sleep();

	hook_to_start = (ptrdiff_t)hook_addr - (ptrdiff_t)start_addr;
	hook_to_end = (ptrdiff_t)hook_addr - (ptrdiff_t)end_addr;
	if (__builtin_labs(hook_to_start) >= FV_BL_MAX_DELTA ||
	    __builtin_labs(hook_to_end) >= FV_BL_MAX_DELTA)
		return -ERANGE;

	while (curr_addr < end_addr) {
		uint32_t raw_insn = 0;
		bool is_bl, is_b;
		uintptr_t dst;
		uint32_t new_insn;
		void *arr_addr[1];
		uint32_t arr_insn[1];
		int res;

		if (copy_from_kernel_nofault(&raw_insn, (void *)curr_addr, sizeof(raw_insn)))
			goto next;

		is_bl = fv_aarch64_is_bl(raw_insn);
		is_b = fv_aarch64_is_b(raw_insn);

		if (type == FV_BRANCH_TYPE_BL && !is_bl)
			goto next;
		if (type == FV_BRANCH_TYPE_B && !is_b)
			goto next;
		if (type == FV_BRANCH_TYPE_B_OR_BL && !is_bl && !is_b)
			goto next;

		dst = curr_addr + fv_aarch64_branch_offset(raw_insn);
		if (dst != symbol_addr)
			goto next;

		new_insn = aarch64_insn_gen_branch_imm(curr_addr, hook_addr,
						       is_bl ? AARCH64_INSN_BRANCH_LINK :
							       AARCH64_INSN_BRANCH_NOLINK);
		if (new_insn == AARCH64_BREAK_FAULT)
			return -EINVAL;

		arr_addr[0] = (void *)curr_addr;
		arr_insn[0] = new_insn;
		res = aarch64_insn_patch_text(arr_addr, arr_insn, 1);
		if (res)
			return res;
		patched++;
next:
		curr_addr += sizeof(uint32_t);
	}

	if (patched_out)
		*patched_out = patched;
	return patched ? 0 : -ENOENT;
}

#endif /* __KERNEL__ */

#endif /* _FV_ARM64_BRANCH_PATCH_H */
