// SPDX-License-Identifier: GPL-2.0-only
/*
 * FuseVeil kernel module entry point: full-.text ThinLTO/PGO-aware ARM64
 * single-instruction branch patching, multi-slot Tier-2 .text linker alignment
 * veneer pool, atomic batch patching, and safe module lifecycle.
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

/* =========================================================================
 * Runtime-resolved kernel helpers for out-of-tree GKI LKM
 * ========================================================================= */

static uintptr_t aarch64_insn_patch_text_fn = 0;
static __nocfi int fv_insn_patch_text(void *addrs[], u32 insns[], int cnt)
{
	fv_assume(!!aarch64_insn_patch_text_fn);
	return ((int (*)(void *[], u32 [], int))aarch64_insn_patch_text_fn)(addrs, insns, cnt);
}
#define aarch64_insn_patch_text fv_insn_patch_text

static uintptr_t aarch64_insn_gen_branch_imm_fn = 0;
static __nocfi u32 fv_insn_gen_branch_imm(unsigned long pc, unsigned long addr,
					  enum aarch64_insn_branch_type type)
{
	fv_assume(!!aarch64_insn_gen_branch_imm_fn);
	return ((u32 (*)(unsigned long, unsigned long, enum aarch64_insn_branch_type))
		aarch64_insn_gen_branch_imm_fn)(pc, addr, type);
}
#define aarch64_insn_gen_branch_imm fv_insn_gen_branch_imm

static uintptr_t kallsyms_lookup_name_fn = 0;
static __nocfi unsigned long fv_kallsyms_lookup_name(const char *name)
{
	fv_assume(!!kallsyms_lookup_name_fn);
	return ((unsigned long (*)(const char *))kallsyms_lookup_name_fn)(name);
}
#define kallsyms_lookup_name fv_kallsyms_lookup_name

module_param(kallsyms_lookup_name_fn, ulong, 0000);
MODULE_PARM_DESC(kallsyms_lookup_name_fn, "Optional kallsyms_lookup_name address");

static bool force_veneer = false;
module_param(force_veneer, bool, 0444);
MODULE_PARM_DESC(force_veneer, "Force Tier-2 core .text linker alignment veneer pool");

static uintptr_t synchronize_rcu_tasks_fn = 0;
static __nocfi void fv_synchronize_rcu_tasks(void)
{
	if (synchronize_rcu_tasks_fn) {
		((void (*)(void))synchronize_rcu_tasks_fn)();
		synchronize_rcu();
	} else {
		synchronize_rcu();
		msleep(20);
	}
}

static int fv_lookup_size_offset(unsigned long addr, unsigned long *sym_size,
				 unsigned long *sym_off)
{
	char buf[KSYM_SYMBOL_LEN];
	char *c_sz, *c_sp, *c_off;
	unsigned long u_sz, u_off;

	if (!addr || !sym_size || !sym_off)
		return 0;
	if (sprint_symbol(buf, addr) <= 0)
		return 0;

	c_sz = strchr(buf, '/');
	if (!c_sz)
		return 0;
	c_sp = strchr(c_sz + 1, ' ');
	if (c_sp)
		*c_sp = '\0';
	if (kstrtoul(c_sz + 1, 0, &u_sz))
		return 0;
	*c_sz = '\0';

	c_off = strchr(buf, '+');
	if (!c_off)
		return 0;
	if (kstrtoul(c_off + 1, 0, &u_off))
		return 0;

	*sym_size = u_sz;
	*sym_off = u_off;
	return 1;
}

static size_t fv_get_ksym_size(uintptr_t addr, size_t fallback)
{
	unsigned long sz = 0, off = 0;

	if (fv_lookup_size_offset(addr, &sz, &off) && sz > off)
		return (size_t)(sz - off);
	return fallback;
}

#include "arm64_branch_patch.h"
#include "fv_hooks.c"

/* =========================================================================
 * kallsyms bootstrap
 * ========================================================================= */

static int fv_bootstrap_kallsyms(uintptr_t anchor)
{
	const int max_iter = 400000;
	const char prefix[] = "kallsyms_lookup_name+";
	char buf[KSYM_SYMBOL_LEN];
	uint32_t ibuf;
	uintptr_t curr = anchor;
	bool up = true;
	int iter = 0;

	while (iter < max_iter) {
		if (!copy_from_kernel_nofault(&ibuf, (void *)curr, sizeof(ibuf)) &&
		    sprint_symbol(buf, curr) >= (int)sizeof(prefix) &&
		    strstarts(buf, prefix)) {
			char *sl = strchr(buf, '/');
			char *pl;
			unsigned long offset = 0;

			if (sl) {
				*sl = '\0';
				pl = strchr(buf, '+');
				if (pl && !kstrtoul(pl + 1, 0, &offset)) {
					uintptr_t base = curr - offset;

					if (sprint_symbol(buf, base) > 0 && strstr(buf, "+0x0")) {
						WRITE_ONCE(kallsyms_lookup_name_fn, base);
						smp_mb();
						pr_info("resolved kallsyms_lookup_name at 0x%lx (iter=%d)\n",
							base, iter);
						return 0;
					}
				}
			}
		}

		if (up) {
			iter++;
			curr = anchor + (uintptr_t)sizeof(uint32_t) * 16U * (uintptr_t)iter;
			up = false;
		} else {
			curr = anchor - (uintptr_t)sizeof(uint32_t) * 16U * (uintptr_t)iter;
			up = true;
		}
	}

	pr_err("failed to locate kallsyms_lookup_name near 0x%lx\n", anchor);
	return -ERANGE;
}

static int fv_bootstrap_symbols(void)
{
	char buf[KSYM_SYMBOL_LEN];

	if (kallsyms_lookup_name_fn) {
		if (sprint_symbol(buf, kallsyms_lookup_name_fn) > 0 &&
		    (strstarts(buf, "kallsyms_lookup_name+0x0/") ||
		     strcmp(buf, "kallsyms_lookup_name+0x0") == 0)) {
			pr_info("using kallsyms_lookup_name param 0x%lx\n",
				kallsyms_lookup_name_fn);
			goto resolve;
		}
		kallsyms_lookup_name_fn = 0;
	}

	if (fv_bootstrap_kallsyms(fv_unwrap_cfi_jt((uintptr_t)&sprint_symbol)))
		return -ENOENT;

resolve:
	aarch64_insn_gen_branch_imm_fn = kallsyms_lookup_name("aarch64_insn_gen_branch_imm");
	aarch64_insn_patch_text_fn = kallsyms_lookup_name("aarch64_insn_patch_text");
	synchronize_rcu_tasks_fn = kallsyms_lookup_name("synchronize_rcu_tasks");
	fv_putname_fn = fv_unwrap_cfi_jt(kallsyms_lookup_name("putname"));
	smp_mb();

	if (!aarch64_insn_patch_text_fn || !aarch64_insn_gen_branch_imm_fn) {
		pr_err("required arm64 text patching symbols unavailable\n");
		return -ENOENT;
	}
	return 0;
}

/* =========================================================================
 * Module-local original-function trampoline patching
 * ========================================================================= */

struct fv_orig_stub_state {
	uintptr_t site;
	unsigned int insn_cnt;
};

static struct fv_orig_stub_state fv_orig_stubs[FV_SLOT_COUNT];

static int fv_patch_orig_stub(enum fv_hook_slot_id slot, uintptr_t stub_sym,
			      uintptr_t target_addr, uintptr_t relay_addr)
{
	uintptr_t stub_entry = fv_unwrap_cfi_jt(stub_sym);
	uintptr_t site = stub_entry + sizeof(uint32_t); /* right after hint #34 */
	ptrdiff_t delta = (ptrdiff_t)target_addr - (ptrdiff_t)site;
	void *addrs[FV_ORIG_STUB_MAX_INSNS];
	uint32_t insns[FV_ORIG_STUB_MAX_INSNS];
	unsigned int cnt, i;
	int ret;

	if (!force_veneer && __builtin_labs(delta) < FV_BL_MAX_DELTA) {
		insns[0] = aarch64_insn_gen_branch_imm(site, target_addr,
						       AARCH64_INSN_BRANCH_NOLINK);
		if (insns[0] == AARCH64_BREAK_FAULT)
			return -EINVAL;
		cnt = 1U;
	} else {
		/*
		 * Hardware BTI safety: NEVER emit raw BR x16 directly into a static
		 * kernel function (which may lack a BTI c landing pad and fault with
		 * EC=0x0d). Always bounce through our core-.text return relay
		 * (bti c; B target_addr), where direct B clears PSTATE.BTYPE=0b00.
		 */
		if (!relay_addr)
			return -ERANGE;
		fv_arm64_emit_mov64(insns, 16U, (uint64_t)relay_addr);
		insns[4] = FV_AARCH64_BR_X16;
		cnt = 5U;
	}

	for (i = 0; i < cnt; i++) {
		uint32_t cur = 0;
		uintptr_t addr = site + i * sizeof(uint32_t);

		if (copy_from_kernel_nofault(&cur, (void *)addr, sizeof(cur)) ||
		    cur != FV_AARCH64_NOP)
			return -EFAULT;
		addrs[i] = (void *)addr;
	}

	ret = aarch64_insn_patch_text(addrs, insns, (int)cnt);
	if (ret)
		return ret;

	fv_orig_stubs[slot].site = site;
	fv_orig_stubs[slot].insn_cnt = cnt;
	return 0;
}

static void fv_unpatch_all_orig_stubs(void)
{
	unsigned int s, i;

	for (s = 0; s < FV_SLOT_COUNT; s++) {
		void *addrs[FV_ORIG_STUB_MAX_INSNS];
		uint32_t insns[FV_ORIG_STUB_MAX_INSNS];
		unsigned int cnt = fv_orig_stubs[s].insn_cnt;

		if (!fv_orig_stubs[s].site || !cnt || cnt > FV_ORIG_STUB_MAX_INSNS)
			continue;
		for (i = 0; i < cnt; i++) {
			addrs[i] = (void *)(fv_orig_stubs[s].site + i * sizeof(uint32_t));
			insns[i] = FV_AARCH64_NOP;
		}
		aarch64_insn_patch_text(addrs, insns, (int)cnt);
		fv_orig_stubs[s].site = 0;
		fv_orig_stubs[s].insn_cnt = 0;
	}
}

/* =========================================================================
 * Multi-slot Tier-2 core .text linker alignment tail veneer pool
 * ========================================================================= */

#define FV_VENEER_MAX_GAP_BYTES     (2UL << 20)
#define FV_VENEER_MAX_SCAN_BYTES    65536U

struct fv_addr_range {
	uintptr_t start;
	uintptr_t end;
};

struct fv_text_ctx {
	uintptr_t stext;
	uintptr_t etext;
	uintptr_t anchor;
	struct fv_addr_range excl[6];
	unsigned int excl_cnt;
};

struct fv_veneer_slot {
	uintptr_t addr;
	uint32_t orig_fill;
};

static struct fv_veneer_slot fv_veneer_slots_installed[FV_MAX_VENEER_SLOTS];
static unsigned int fv_veneer_slot_cnt = 0;

static void fv_text_add_excl(struct fv_text_ctx *ctx, uintptr_t start, uintptr_t end)
{
	if (!start || start >= ctx->etext || ctx->excl_cnt >= ARRAY_SIZE(ctx->excl))
		return;
	if (!end)
		end = (ctx->etext - start < 65536U) ? ctx->etext : (start + 65536U);
	if (end <= start)
		return;
	ctx->excl[ctx->excl_cnt].start = start;
	ctx->excl[ctx->excl_cnt].end = end;
	ctx->excl_cnt++;
}

static bool fv_text_overlaps_excl(const struct fv_text_ctx *ctx,
				  uintptr_t start, uintptr_t end)
{
	unsigned int i;

	for (i = 0; i < ctx->excl_cnt; i++) {
		if (start < ctx->excl[i].end && end > ctx->excl[i].start)
			return true;
	}
	return false;
}

static int fv_init_text_ctx(struct fv_text_ctx *ctx, uintptr_t anchor_addr)
{
	uintptr_t hyp_idmap_start = kallsyms_lookup_name("__hyp_idmap_text_start");
	uintptr_t hyp_start = kallsyms_lookup_name("__hyp_text_start");
	uintptr_t hyp_end = kallsyms_lookup_name("__hyp_text_end");
	uintptr_t idmap_start = kallsyms_lookup_name("__idmap_text_start");
	uintptr_t idmap_end = kallsyms_lookup_name("__idmap_text_end");
	uintptr_t tramp_start = kallsyms_lookup_name("__entry_tramp_text_start");
	uintptr_t tramp_end = kallsyms_lookup_name("__entry_tramp_text_end");
	uintptr_t hib_start = kallsyms_lookup_name("__hibernate_exit_text_start");
	uintptr_t hib_end = kallsyms_lookup_name("__hibernate_exit_text_end");

	memset(ctx, 0, sizeof(*ctx));
	ctx->stext = kallsyms_lookup_name("_stext");
	ctx->etext = kallsyms_lookup_name("_etext");
	ctx->anchor = anchor_addr;

	if (!ctx->stext || !ctx->etext || ctx->etext <= ctx->stext)
		return -ENOENT;

	fv_text_add_excl(ctx, hyp_idmap_start, hyp_end);
	fv_text_add_excl(ctx, hyp_start, hyp_end);
	fv_text_add_excl(ctx, idmap_start, idmap_end);
	fv_text_add_excl(ctx, tramp_start, tramp_end);
	fv_text_add_excl(ctx, hib_start, hib_end);
	return 0;
}

static bool fv_is_empty_symbol_gap(uintptr_t gap_start, uintptr_t gap_end)
{
	unsigned long sz = 0, off = 0;

	if (!gap_start || !gap_end || gap_end <= gap_start ||
	    (gap_end - gap_start) > FV_VENEER_MAX_GAP_BYTES)
		return false;
	if (!fv_lookup_size_offset(gap_start, &sz, &off))
		return false;
	return off == 0 && gap_start + sz == gap_end;
}

static bool fv_veneer_slot_already_used(uintptr_t start, uintptr_t end)
{
	unsigned int i;

	for (i = 0; i < fv_veneer_slot_cnt; i++) {
		uintptr_t s = fv_veneer_slots_installed[i].addr;
		uintptr_t e = s + FV_VENEER_SLOT_STRIDE;

		if (start < e && end > s)
			return true;
	}
	return false;
}

static bool fv_veneer_scan_one_fill(const struct fv_text_ctx *ctx,
				    uintptr_t gap_start, uintptr_t gap_end,
				    size_t lead_guard,
				    bool require_sym_end_at_etext,
				    uint32_t want_fill, uintptr_t *slot_out)
{
	uintptr_t scan_floor = gap_start;
	uintptr_t slot;

	if (!gap_start || !gap_end || gap_end <= gap_start)
		return false;
	if (gap_start < ctx->stext || gap_end > ctx->etext)
		return false;
	if ((gap_end - gap_start) < lead_guard + FV_VENEER_SLOT_STRIDE)
		return false;
	if ((gap_end - gap_start) > FV_VENEER_MAX_SCAN_BYTES)
		scan_floor = gap_end - FV_VENEER_MAX_SCAN_BYTES;

	slot = (gap_end - FV_VENEER_SLOT_STRIDE) & ~(uintptr_t)(FV_VENEER_SLOT_STRIDE - 1U);
	while (slot >= scan_floor + lead_guard) {
		uintptr_t win_start = slot - lead_guard;
		uintptr_t win_end = slot + FV_VENEER_SLOT_STRIDE;
		uintptr_t p;
		bool ok = true;

		if (fv_veneer_slot_already_used(slot, win_end) ||
		    fv_text_overlaps_excl(ctx, win_start, win_end))
			goto next_slot;

		if (ctx->anchor &&
		    __builtin_labs((ptrdiff_t)slot - (ptrdiff_t)ctx->anchor) >= FV_BL_MAX_DELTA)
			goto next_slot;

		if (require_sym_end_at_etext) {
			unsigned long sym_sz = 0, sym_off = 0;

			if (!fv_lookup_size_offset(slot, &sym_sz, &sym_off) ||
			    sym_off < lead_guard ||
			    (slot - sym_off) + sym_sz != ctx->etext)
				goto next_slot;
		}

		for (p = win_start; p < win_end; p += sizeof(uint32_t)) {
			uint32_t w = 0;

			/* Allow already-installed neighbor slots inside lead_guard */
			if (p < slot && fv_veneer_slot_already_used(p, p + sizeof(uint32_t)))
				continue;

			if (copy_from_kernel_nofault(&w, (void *)p, sizeof(w)) || w != want_fill) {
				ok = false;
				break;
			}
		}

		if (ok) {
			*slot_out = slot;
			return true;
		}

next_slot:
		if (slot < FV_VENEER_SLOT_STRIDE)
			break;
		slot -= FV_VENEER_SLOT_STRIDE;
	}

	return false;
}

static bool fv_veneer_scan_one(const struct fv_text_ctx *ctx,
			       uintptr_t gap_start, uintptr_t gap_end,
			       size_t lead_guard,
			       bool require_sym_end_at_etext,
			       uintptr_t *slot_out, uint32_t *fill_out)
{
	if (fv_veneer_scan_one_fill(ctx, gap_start, gap_end, lead_guard,
				    require_sym_end_at_etext, 0U, slot_out)) {
		*fill_out = 0U;
		return true;
	}
	if (fv_veneer_scan_one_fill(ctx, gap_start, gap_end, lead_guard,
				    require_sym_end_at_etext, FV_AARCH64_NOP, slot_out)) {
		*fill_out = FV_AARCH64_NOP;
		return true;
	}
	return false;
}

static void fv_veneer_pool_unpatch(void)
{
	unsigned int s, i;

	for (s = 0; s < fv_veneer_slot_cnt; s++) {
		uintptr_t slot_addr = fv_veneer_slots_installed[s].addr;
		uint32_t orig_fill = fv_veneer_slots_installed[s].orig_fill;
		void *addrs[FV_VENEER_SLOT_INSNS];
		uint32_t insns[FV_VENEER_SLOT_INSNS];

		if (!slot_addr)
			continue;
		for (i = 0; i < FV_VENEER_SLOT_INSNS; i++) {
			addrs[i] = (void *)(slot_addr + i * sizeof(uint32_t));
			insns[i] = orig_fill;
		}
		aarch64_insn_patch_text(addrs, insns, (int)FV_VENEER_SLOT_INSNS);
	}

	fv_veneer_slot_cnt = 0;
	WRITE_ONCE(fv_installed_veneers, 0);
}

/*
 * Scatter-allocate 32B Tier-2 dual slots ONLY for active hooks (slot_counts[s] > 0)
 * across all verified linker alignment padding gaps in [_stext, _etext):
 *   [+0 ..+23] 6-insn forward veneer  (caller -> fv_hook_* in .ko)
 *   [+24..+31] 2-insn return relay    (bti c; B orig_target -> BTI-immune)
 */
static int fv_veneer_pool_install(const struct fv_text_ctx *ctx,
				  const uintptr_t *hook_targets,
				  const uintptr_t *orig_targets,
				  const unsigned int *slot_counts,
				  unsigned int slot_cnt,
				  uintptr_t *veneer_addrs_out,
				  uintptr_t *relay_addrs_out)
{
	uintptr_t hyp_idmap_start = kallsyms_lookup_name("__hyp_idmap_text_start");
	uintptr_t hyp_start = kallsyms_lookup_name("__hyp_text_start");
	uintptr_t hyp_end = kallsyms_lookup_name("__hyp_text_end");
	uintptr_t kprobes_end = kallsyms_lookup_name("__kprobes_text_end");
	uintptr_t hyp_begin = hyp_idmap_start ? hyp_idmap_start : hyp_start;
	uintptr_t etext_floor;
	unsigned int s, i;

	if (!slot_cnt || slot_cnt > FV_MAX_VENEER_SLOTS)
		return -EINVAL;
	if ((ctx->etext & 0xfffU) != 0U)
		return -ENOENT;

	etext_floor = (ctx->etext > FV_VENEER_MAX_SCAN_BYTES &&
		       ctx->etext - FV_VENEER_MAX_SCAN_BYTES > ctx->stext)
		? (ctx->etext - FV_VENEER_MAX_SCAN_BYTES) : ctx->stext;
	for (i = 0; i < ctx->excl_cnt; i++) {
		if (ctx->excl[i].end > etext_floor && ctx->excl[i].end < ctx->etext)
			etext_floor = ctx->excl[i].end;
	}
	if (hyp_end && hyp_end < ctx->etext && hyp_end > etext_floor)
		etext_floor = hyp_end;

	fv_veneer_slot_cnt = 0;
	for (s = 0; s < slot_cnt; s++) {
		uintptr_t slot_addr = 0;
		uintptr_t relay_addr = 0;
		uint32_t orig_fill = 0;
		bool found = false;
		void *addrs[FV_VENEER_SLOT_INSNS];
		uint32_t insns[FV_VENEER_SLOT_INSNS];
		uint32_t relay_b;
		int ret;

		veneer_addrs_out[s] = 0;
		relay_addrs_out[s] = 0;
		if (!hook_targets[s] || !orig_targets[s] || !slot_counts[s])
			continue;

		if (!found && fv_is_empty_symbol_gap(hyp_end, ctx->etext))
			found = fv_veneer_scan_one(ctx, hyp_end, ctx->etext, 32U, false,
						   &slot_addr, &orig_fill);
		if (!found && fv_is_empty_symbol_gap(kprobes_end, hyp_begin))
			found = fv_veneer_scan_one(ctx, kprobes_end, hyp_begin, 32U, false,
						   &slot_addr, &orig_fill);
		if (!found && !hyp_end && fv_is_empty_symbol_gap(kprobes_end, ctx->etext))
			found = fv_veneer_scan_one(ctx, kprobes_end, ctx->etext, 32U, false,
						   &slot_addr, &orig_fill);
		if (!found)
			found = fv_veneer_scan_one(ctx, etext_floor, ctx->etext, 96U, true,
						   &slot_addr, &orig_fill);

		if (!found) {
			pr_err("no verified 32B linker alignment slot for hook %u\n", s);
			fv_veneer_pool_unpatch();
			return -ENOSPC;
		}

		relay_addr = slot_addr + FV_VENEER_RELAY_OFF;
		if (__builtin_labs((ptrdiff_t)orig_targets[s] -
				   (ptrdiff_t)(relay_addr + sizeof(uint32_t))) >= FV_BL_MAX_DELTA) {
			pr_err("return relay out of B range for hook %u\n", s);
			fv_veneer_pool_unpatch();
			return -ERANGE;
		}
		relay_b = aarch64_insn_gen_branch_imm(relay_addr + sizeof(uint32_t),
						      orig_targets[s],
						      AARCH64_INSN_BRANCH_NOLINK);
		if (relay_b == AARCH64_BREAK_FAULT) {
			fv_veneer_pool_unpatch();
			return -EINVAL;
		}

		fv_arm64_build_veneer(insns, (uint64_t)hook_targets[s]);
		insns[6] = FV_AARCH64_BTI_C;
		insns[7] = relay_b;
		for (i = 0; i < FV_VENEER_SLOT_INSNS; i++)
			addrs[i] = (void *)(slot_addr + i * sizeof(uint32_t));
		ret = aarch64_insn_patch_text(addrs, insns, (int)FV_VENEER_SLOT_INSNS);
		if (ret) {
			fv_veneer_pool_unpatch();
			return ret;
		}

		fv_veneer_slots_installed[fv_veneer_slot_cnt].addr = slot_addr;
		fv_veneer_slots_installed[fv_veneer_slot_cnt].orig_fill = orig_fill;
		fv_veneer_slot_cnt++;
		veneer_addrs_out[s] = slot_addr;
		relay_addrs_out[s] = relay_addr;
	}

	WRITE_ONCE(fv_installed_veneers, fv_veneer_slot_cnt);
	pr_info("installed %u scatter-allocated Tier-2 veneers (with BTI-safe return relays)\n",
		fv_veneer_slot_cnt);
	return 0;
}

/* =========================================================================
 * Full-.text ThinLTO/PGO-aware callsite discovery & atomic batch patching
 * ========================================================================= */

#define FV_MAX_PATCHED_SITES   256U
#define FV_ESTIMATE_SYM_SZ     (512U * 4U)

struct fv_hook_spec {
	enum fv_hook_slot_id slot;
	uint32_t hook_bit;
	bool required;
	bool check_putname;
	const char *sym_names[2];
	uintptr_t orig_stub_addr;
	uintptr_t hook_fn_addr;
};

struct fv_site_record {
	uintptr_t pc;
	uint32_t orig_insn;
	uint8_t slot;
	bool is_bl;
};

static struct fv_site_record fv_sites[FV_MAX_PATCHED_SITES];
static unsigned int fv_site_cnt = 0;

/*
 * Caller filter per hook slot. Runs only for the small handful of PCs in
 * [_stext, _etext) whose B/BL already targets one of our 8 hooked VFS functions.
 *
 * Crucially, for filename_lookup we EXCLUDE kern_path* / vfs_path_lookup* so
 * our own symlink resolver (kern_path inside fv_classify_raw_at) never recurses.
 */
static bool fv_caller_allowed(enum fv_hook_slot_id slot, const char *sym)
{
	if (!sym || !sym[0])
		return false;

	switch (slot) {
	case FV_SLOT_ITERATE_DIR:
		return strstr(sym, "getdents") != NULL;

	case FV_SLOT_USER_PATH_AT:
		if (strstarts(sym, "user_path_at") ||
		    strstarts(sym, "path_mount") ||
		    strstarts(sym, "do_mount") ||
		    strstarts(sym, "do_move_mount") ||
		    strstarts(sym, "do_umount") ||
		    strstarts(sym, "init_"))
			return false;
		return true;

	case FV_SLOT_FILENAME_LOOKUP:
		if (strstr(sym, "kern_path") != NULL ||
		    strstr(sym, "vfs_path_lookup") != NULL ||
		    strstarts(sym, "user_path_at") ||
		    strstarts(sym, "filename_lookup") ||
		    strstarts(sym, "path_mount") ||
		    strstarts(sym, "do_mount") ||
		    strstarts(sym, "do_move_mount") ||
		    strstarts(sym, "do_umount") ||
		    strstarts(sym, "init_"))
			return false;
		return true;

	case FV_SLOT_DO_SYS_OPEN:
		return !strstarts(sym, "do_sys_open");

	case FV_SLOT_DO_SYS_OPENAT2:
		return !strstarts(sym, "do_sys_open");

	case FV_SLOT_DO_FILP_OPEN:
		if (strstarts(sym, "filp_open") ||
		    strstarts(sym, "file_open_root") ||
		    strstarts(sym, "do_filp_open") ||
		    strstarts(sym, "do_sys_open") ||
		    strstarts(sym, "kernel_read_file"))
			return false;
		return true;

	case FV_SLOT_PATH_OPENAT:
		/* Only when do_filp_open() was ThinLTO/PGO-inlined into open callers */
		return strstarts(sym, "__arm64_sys_open") ||
		       strstarts(sym, "__arm64_sys_creat") ||
		       strstarts(sym, "__arm64_compat_sys_open") ||
		       strstarts(sym, "__arm64_compat_sys_creat") ||
		       strstarts(sym, "__do_sys_open") ||
		       strstarts(sym, "__se_sys_open") ||
		       strstarts(sym, "__do_sys_creat") ||
		       strstarts(sym, "__se_sys_creat") ||
		       strstarts(sym, "do_open_execat") ||
		       strstarts(sym, "io_openat");

	case FV_SLOT_DO_MKDIRAT:
		return !strstarts(sym, "do_mkdirat") && strstr(sym, "mkdir") != NULL;

	case FV_SLOT_DO_MKNODAT:
		return !strstarts(sym, "do_mknodat") && strstr(sym, "mknod") != NULL;

	case FV_SLOT_DO_UNLINKAT:
		return !strstarts(sym, "do_unlinkat") && strstr(sym, "unlink") != NULL;

	case FV_SLOT_DO_RMDIR:
		return !strstarts(sym, "do_rmdir") &&
		       (strstr(sym, "unlink") != NULL || strstr(sym, "rmdir") != NULL);

	case FV_SLOT_DO_RENAMEAT2:
		return !strstarts(sym, "do_renameat2") &&
		       !strstarts(sym, "filename_renameat2") &&
		       strstr(sym, "rename") != NULL;

	case FV_SLOT_VFS_GETATTR:
		/* Only hook userspace stat/fstat/fstatat/statx paths (no inode lock held) */
		return !strstarts(sym, "vfs_getattr") && strstr(sym, "stat") != NULL;

	case FV_SLOT_VFS_GETATTR_NOSEC:
		/* Catches stat/fstat/newfstatat when ThinLTO/PGO inlines vfs_getattr() */
		return !strstarts(sym, "vfs_getattr") && strstr(sym, "stat") != NULL;

	default:
		return false;
	}
}

static int fv_apply_site_batch(const uintptr_t *branch_targets)
{
	void **addrs;
	uint32_t *insns;
	unsigned int i;
	int ret;

	if (fv_site_cnt == 0)
		return -ENOENT;

	addrs = kmalloc_array(fv_site_cnt, sizeof(*addrs), GFP_KERNEL);
	insns = kmalloc_array(fv_site_cnt, sizeof(*insns), GFP_KERNEL);
	if (!addrs || !insns) {
		kfree(addrs);
		kfree(insns);
		return -ENOMEM;
	}

	for (i = 0; i < fv_site_cnt; i++) {
		uintptr_t pc = fv_sites[i].pc;
		uintptr_t dst = branch_targets[fv_sites[i].slot];
		uint32_t encoded;

		if (!dst || __builtin_labs((ptrdiff_t)dst - (ptrdiff_t)pc) >= FV_BL_MAX_DELTA) {
			kfree(addrs);
			kfree(insns);
			return -ERANGE;
		}
		encoded = aarch64_insn_gen_branch_imm(pc, dst,
						      fv_sites[i].is_bl ?
						      AARCH64_INSN_BRANCH_LINK :
						      AARCH64_INSN_BRANCH_NOLINK);
		if (encoded == AARCH64_BREAK_FAULT) {
			kfree(addrs);
			kfree(insns);
			return -EINVAL;
		}
		addrs[i] = (void *)pc;
		insns[i] = encoded;
	}

	ret = aarch64_insn_patch_text(addrs, insns, (int)fv_site_cnt);
	kfree(addrs);
	kfree(insns);
	return ret;
}

static void fv_rollback_all_sites(void)
{
	void **addrs;
	uint32_t *insns;
	unsigned int i;

	if (fv_site_cnt == 0)
		return;

	addrs = kmalloc_array(fv_site_cnt, sizeof(*addrs), GFP_KERNEL);
	insns = kmalloc_array(fv_site_cnt, sizeof(*insns), GFP_KERNEL);
	if (addrs && insns) {
		for (i = 0; i < fv_site_cnt; i++) {
			addrs[i] = (void *)fv_sites[i].pc;
			insns[i] = fv_sites[i].orig_insn;
		}
		if (aarch64_insn_patch_text(addrs, insns, (int)fv_site_cnt))
			pr_warn("batch rollback failed, falling back per-site\n");
	} else {
		for (i = 0; i < fv_site_cnt; i++) {
			void *a[1] = { (void *)fv_sites[i].pc };
			uint32_t w[1] = { fv_sites[i].orig_insn };

			aarch64_insn_patch_text(a, w, 1);
		}
	}
	kfree(addrs);
	kfree(insns);

	fv_site_cnt = 0;
	WRITE_ONCE(fv_active_hook_mask, 0);
	WRITE_ONCE(fv_total_patched_callsites, 0);
}

static int fv_install_all_hooks(void)
{
	struct fv_hook_spec specs[FV_SLOT_COUNT] = {
		[FV_SLOT_ITERATE_DIR] = {
			.slot = FV_SLOT_ITERATE_DIR,
			.hook_bit = FV_HOOK_ITERATE_DIR,
			.required = true,
			.check_putname = false,
			.sym_names = { "iterate_dir", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_iterate_dir,
			.hook_fn_addr = (uintptr_t)&fv_hook_iterate_dir,
		},
		[FV_SLOT_USER_PATH_AT] = {
			.slot = FV_SLOT_USER_PATH_AT,
			.hook_bit = FV_HOOK_USER_PATH_AT,
			.required = false,
			.check_putname = false,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 11, 0)
			.sym_names = { "user_path_at_empty", NULL },
#else
			.sym_names = { "user_path_at", NULL },
#endif
			.orig_stub_addr = (uintptr_t)&fv_orig_user_path_at,
			.hook_fn_addr = (uintptr_t)&fv_hook_user_path_at,
		},
		[FV_SLOT_FILENAME_LOOKUP] = {
			.slot = FV_SLOT_FILENAME_LOOKUP,
			.hook_bit = FV_HOOK_FILENAME_LOOKUP,
			.required = false,
			.check_putname = false,
			.sym_names = { "filename_lookup", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_filename_lookup,
			.hook_fn_addr = (uintptr_t)&fv_hook_filename_lookup,
		},
		[FV_SLOT_DO_SYS_OPEN] = {
			.slot = FV_SLOT_DO_SYS_OPEN,
			.hook_bit = FV_HOOK_DO_SYS_OPEN,
			.required = false,
			.check_putname = false,
			.sym_names = { "do_sys_open", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_sys_open,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_sys_open,
		},
		[FV_SLOT_DO_SYS_OPENAT2] = {
			.slot = FV_SLOT_DO_SYS_OPENAT2,
			.hook_bit = FV_HOOK_DO_SYS_OPENAT2,
			.required = false,
			.check_putname = false,
			.sym_names = { "do_sys_openat2", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_sys_openat2,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_sys_openat2,
		},
		[FV_SLOT_DO_FILP_OPEN] = {
			.slot = FV_SLOT_DO_FILP_OPEN,
			.hook_bit = FV_HOOK_DO_FILP_OPEN,
			.required = false,
			.check_putname = false,
			.sym_names = { "do_filp_open", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_filp_open,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_filp_open,
		},
		[FV_SLOT_PATH_OPENAT] = {
			.slot = FV_SLOT_PATH_OPENAT,
			.hook_bit = FV_HOOK_PATH_OPENAT,
			.required = false,
			.check_putname = false,
			.sym_names = { "path_openat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_path_openat,
			.hook_fn_addr = (uintptr_t)&fv_hook_path_openat,
		},
		[FV_SLOT_DO_MKDIRAT] = {
			.slot = FV_SLOT_DO_MKDIRAT,
			.hook_bit = FV_HOOK_DO_MKDIRAT,
			.required = false,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.sym_names = { "do_mkdirat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_mkdirat,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_mkdirat,
		},
		[FV_SLOT_DO_MKNODAT] = {
			.slot = FV_SLOT_DO_MKNODAT,
			.hook_bit = FV_HOOK_DO_MKNODAT,
			.required = false,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.sym_names = { "do_mknodat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_mknodat,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_mknodat,
		},
		[FV_SLOT_DO_UNLINKAT] = {
			.slot = FV_SLOT_DO_UNLINKAT,
			.hook_bit = FV_HOOK_DO_UNLINKAT,
			.required = false,
			.check_putname = true,
			.sym_names = { "do_unlinkat", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_unlinkat,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_unlinkat,
		},
		[FV_SLOT_DO_RMDIR] = {
			.slot = FV_SLOT_DO_RMDIR,
			.hook_bit = FV_HOOK_DO_RMDIR,
			.required = false,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.sym_names = { "do_rmdir", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_rmdir,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_rmdir,
		},
		[FV_SLOT_DO_RENAMEAT2] = {
			.slot = FV_SLOT_DO_RENAMEAT2,
			.hook_bit = FV_HOOK_DO_RENAMEAT2,
			.required = false,
			.check_putname = (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)),
			.sym_names = { "do_renameat2", "filename_renameat2" },
			.orig_stub_addr = (uintptr_t)&fv_orig_do_renameat2,
			.hook_fn_addr = (uintptr_t)&fv_hook_do_renameat2,
		},
		[FV_SLOT_VFS_GETATTR] = {
			.slot = FV_SLOT_VFS_GETATTR,
			.hook_bit = FV_HOOK_VFS_GETATTR,
			.required = false,
			.check_putname = false,
			.sym_names = { "vfs_getattr", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_vfs_getattr,
			.hook_fn_addr = (uintptr_t)&fv_hook_vfs_getattr,
		},
		[FV_SLOT_VFS_GETATTR_NOSEC] = {
			.slot = FV_SLOT_VFS_GETATTR_NOSEC,
			.hook_bit = FV_HOOK_VFS_GETATTR_NOSEC,
			.required = false,
			.check_putname = false,
			.sym_names = { "vfs_getattr_nosec", NULL },
			.orig_stub_addr = (uintptr_t)&fv_orig_vfs_getattr_nosec,
			.hook_fn_addr = (uintptr_t)&fv_hook_vfs_getattr_nosec,
		},
	};

	struct fv_text_ctx tctx;
	uintptr_t resolved_syms[FV_SLOT_COUNT] = { 0 };
	uintptr_t resolved_cfi[FV_SLOT_COUNT] = { 0 };
	uintptr_t hook_bodies[FV_SLOT_COUNT] = { 0 };
	uintptr_t branch_targets[FV_SLOT_COUNT] = { 0 };
	uintptr_t relay_addrs[FV_SLOT_COUNT] = { 0 };
	unsigned int slot_counts[FV_SLOT_COUNT] = { 0 };
	uintptr_t putname_cfi = kallsyms_lookup_name("putname.cfi_jt");
	uintptr_t anchor = 0;
	bool need_veneer = force_veneer;
	uintptr_t pc;
	unsigned int s, c;
	uint32_t mask = 0;
	int ret;

	/* Phase 1: resolve targets, unwrap .cfi_jt, detect putname ownership */
	for (s = 0; s < FV_SLOT_COUNT; s++) {
		char cfi_buf[64];
		const char *chosen = NULL;
		uintptr_t raw = 0;

		for (c = 0; c < 2 && specs[s].sym_names[c]; c++) {
			raw = kallsyms_lookup_name(specs[s].sym_names[c]);
			if (raw) {
				chosen = specs[s].sym_names[c];
				break;
			}
		}

		if (!raw) {
			if (specs[s].required) {
				pr_err("required kernel symbol %s not found\n",
				       specs[s].sym_names[0]);
				return -ENOENT;
			}
			continue;
		}

		resolved_syms[s] = fv_unwrap_cfi_jt(raw);
		snprintf(cfi_buf, sizeof(cfi_buf), "%s.cfi_jt", chosen);
		resolved_cfi[s] = kallsyms_lookup_name(cfi_buf);
		hook_bodies[s] = fv_unwrap_cfi_jt(specs[s].hook_fn_addr);

		if (!anchor)
			anchor = resolved_syms[s];

		if (specs[s].check_putname && fv_putname_fn) {
			size_t fn_sz = fv_get_ksym_size(resolved_syms[s], FV_ESTIMATE_SYM_SZ);
			bool scanned = fv_func_calls_symbol(
				resolved_syms[s], fn_sz, fv_putname_fn, putname_cfi, "putname.");
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 15, 0)
			fv_slot_consumes_filename[s] = true;
#else
			fv_slot_consumes_filename[s] = scanned;
#endif
			pr_info("slot %s consumes_filename=%d (scanned=%d)\n",
				chosen, fv_slot_consumes_filename[s] ? 1 : 0, scanned ? 1 : 0);
		}
	}

	ret = fv_init_text_ctx(&tctx, anchor);
	if (ret) {
		pr_err("failed to determine kernel [_stext, _etext) bounds\n");
		return ret;
	}

	/*
	 * Phase 2: single linear pass over core [_stext, _etext) (skipping hyp/idmap/tramp/hib)
	 * to discover ALL B/BL callsites targeting our 8 hooks — 100% resilient to Clang
	 * ThinLTO / AutoFDO / PGO inlining of user_path_at_empty / vfs_statx / do_sys_openat2.
	 */
	fv_site_cnt = 0;
	for (pc = tctx.stext; pc < tctx.etext; pc += sizeof(uint32_t)) {
		uint32_t insn = 0;
		uintptr_t dst;
		bool is_bl;

		if ((pc & 0xffffU) == 0)
			cond_resched();

		if (fv_text_overlaps_excl(&tctx, pc, pc + sizeof(uint32_t))) {
			unsigned int e;

			for (e = 0; e < tctx.excl_cnt; e++) {
				if (pc >= tctx.excl[e].start && pc < tctx.excl[e].end) {
					pc = (tctx.excl[e].end & ~(uintptr_t)3U) - sizeof(uint32_t);
					break;
				}
			}
			continue;
		}

		if (copy_from_kernel_nofault(&insn, (void *)pc, sizeof(insn)))
			continue;

		/* Fast check: ARM64 B (0x14......) or BL (0x94......) */
		if ((insn & 0x7c000000U) != 0x14000000U)
			continue;

		dst = pc + fv_aarch64_branch_offset(insn);
		is_bl = (insn & 0x80000000U) != 0;

		for (s = 0; s < FV_SLOT_COUNT; s++) {
			if (!resolved_syms[s])
				continue;
			if (dst == resolved_syms[s] ||
			    (resolved_cfi[s] && dst == resolved_cfi[s])) {
				char sym[KSYM_SYMBOL_LEN];

				if (sprint_symbol(sym, pc) > 0 &&
				    fv_caller_allowed((enum fv_hook_slot_id)s, sym)) {
					if (fv_site_cnt < FV_MAX_PATCHED_SITES) {
						fv_sites[fv_site_cnt].pc = pc;
						fv_sites[fv_site_cnt].orig_insn = insn;
						fv_sites[fv_site_cnt].slot = (uint8_t)s;
						fv_sites[fv_site_cnt].is_bl = is_bl;
						fv_site_cnt++;
						slot_counts[s]++;
						if (__builtin_labs((ptrdiff_t)hook_bodies[s] - (ptrdiff_t)pc) >=
						    FV_BL_MAX_DELTA)
							need_veneer = true;
					} else {
						pr_warn_once("reached FV_MAX_PATCHED_SITES (%u), skipping extra sites\n",
							     FV_MAX_PATCHED_SITES);
					}
				}
				break;
			}
		}
	}

	for (s = 0; s < FV_SLOT_COUNT; s++) {
		if (slot_counts[s] > 0) {
			mask |= specs[s].hook_bit;
			pr_info("discovered %s: %u sites\n", specs[s].sym_names[0], slot_counts[s]);
		} else if (specs[s].required) {
			pr_err("required hook %s has 0 discovered callsites\n", specs[s].sym_names[0]);
			fv_site_cnt = 0;
			fv_unpatch_all_orig_stubs();
			return -ENOENT;
		}
	}

	if (!(mask & (FV_HOOK_USER_PATH_AT | FV_HOOK_FILENAME_LOOKUP))) {
		pr_err("neither user_path_at nor filename_lookup discovered any callsites\n");
		fv_site_cnt = 0;
		fv_unpatch_all_orig_stubs();
		return -ENOENT;
	}

	if (!(mask & (FV_HOOK_DO_SYS_OPEN | FV_HOOK_DO_SYS_OPENAT2 |
		      FV_HOOK_DO_FILP_OPEN | FV_HOOK_PATH_OPENAT))) {
		pr_err("none of do_sys_open / do_sys_openat2 / do_filp_open / path_openat discovered any callsites\n");
		fv_site_cnt = 0;
		fv_unpatch_all_orig_stubs();
		return -ENOENT;
	}

	/* Check whether any active orig stub also exceeds +/-128MB (needs BTI-safe return relay) */
	if (!need_veneer) {
		for (s = 0; s < FV_SLOT_COUNT; s++) {
			if (slot_counts[s] > 0 && resolved_syms[s]) {
				uintptr_t orig_site = fv_unwrap_cfi_jt(specs[s].orig_stub_addr) +
						      sizeof(uint32_t);
				if (__builtin_labs((ptrdiff_t)resolved_syms[s] -
						   (ptrdiff_t)orig_site) >= FV_BL_MAX_DELTA) {
					need_veneer = true;
					break;
				}
			}
		}
	}

	/* Phase 3: prepare Tier-1 direct or Tier-2 scatter-allocated dual veneer+relay targets */
	if (need_veneer) {
		ret = fv_veneer_pool_install(&tctx, hook_bodies, resolved_syms, slot_counts,
					     FV_SLOT_COUNT, branch_targets, relay_addrs);
		if (ret) {
			fv_site_cnt = 0;
			return ret;
		}
		WRITE_ONCE(fv_backend_type, FV_BACKEND_RAW_VENEER);
	} else {
		for (s = 0; s < FV_SLOT_COUNT; s++)
			branch_targets[s] = hook_bodies[s];
		WRITE_ONCE(fv_backend_type, FV_BACKEND_RAW_DIRECT);
	}

	/* Phase 3.5: patch module-local fv_orig_* stubs (direct B or BTI-safe return relay) */
	for (s = 0; s < FV_SLOT_COUNT; s++) {
		if (!slot_counts[s] || !resolved_syms[s])
			continue;
		ret = fv_patch_orig_stub(specs[s].slot, specs[s].orig_stub_addr,
					 resolved_syms[s], relay_addrs[s]);
		if (ret) {
			fv_site_cnt = 0;
			fv_unpatch_all_orig_stubs();
			fv_veneer_pool_unpatch();
			return ret;
		}
	}

	/* Phase 4: atomically patch all discovered callsites in one batch */
	ret = fv_apply_site_batch(branch_targets);
	if (ret == -ERANGE && !need_veneer) {
		fv_unpatch_all_orig_stubs();
		ret = fv_veneer_pool_install(&tctx, hook_bodies, resolved_syms, slot_counts,
					     FV_SLOT_COUNT, branch_targets, relay_addrs);
		if (ret) {
			fv_site_cnt = 0;
			return ret;
		}
		for (s = 0; s < FV_SLOT_COUNT; s++) {
			if (!slot_counts[s] || !resolved_syms[s])
				continue;
			ret = fv_patch_orig_stub(specs[s].slot, specs[s].orig_stub_addr,
						 resolved_syms[s], relay_addrs[s]);
			if (ret) {
				fv_site_cnt = 0;
				fv_unpatch_all_orig_stubs();
				fv_veneer_pool_unpatch();
				return ret;
			}
		}
		WRITE_ONCE(fv_backend_type, FV_BACKEND_RAW_VENEER);
		ret = fv_apply_site_batch(branch_targets);
	}
	if (ret) {
		pr_err("atomic batch patch of %u sites failed: %d\n", fv_site_cnt, ret);
		fv_site_cnt = 0;
		fv_veneer_pool_unpatch();
		fv_unpatch_all_orig_stubs();
		return ret;
	}

	WRITE_ONCE(fv_active_hook_mask, mask);
	WRITE_ONCE(fv_total_patched_callsites, fv_site_cnt);
	pr_info("active! backend=%s hook_mask=0x%x sites=%u veneers=%u\n",
		(READ_ONCE(fv_backend_type) == FV_BACKEND_RAW_VENEER) ? "raw-veneer" : "raw-direct",
		mask, fv_site_cnt, READ_ONCE(fv_installed_veneers));
	return 0;
}

static int __init fuseveil_init(void)
{
	int ret;

	BUILD_BUG_ON(sizeof(FV_CTL_MAGIC_PATH) - 1 != FV_CTL_MAGIC_PATH_LEN);
	BUILD_BUG_ON(FV_SLOT_COUNT > FV_MAX_VENEER_SLOTS);

	fv_boot_salt = get_random_u64();
	if (!fv_boot_salt)
		fv_boot_salt = (u64)ktime_get_ns() ^ 0x9e3779b97f4a7c15ULL;

	ret = fv_bootstrap_symbols();
	if (ret)
		return ret;

	ret = fv_policy_install_default();
	if (ret)
		return ret;

	ret = fv_install_all_hooks();
	if (ret) {
		fv_policy_destroy_all();
		return ret;
	}

	return 0;
}

static void __exit fuseveil_exit(void)
{
	unsigned int wait_ms = 0;
	long inflight;

	/*
	 * Strict 4-phase safe unload for sleeping VFS/FUSE hooks:
	 *  1. Restore all patched callsites so no new callers enter hooks/veneers.
	 *  2. synchronize_rcu_tasks() drains any task in a veneer or hook prologue
	 *     before fv_inflight_enter().
	 *  3. Wait for per-CPU inflight sum == 0 so every thread sleeping inside
	 *     fv_orig_* (e.g. waiting on /dev/fuse MediaProvider) has returned.
	 *  4. Second synchronize_rcu_tasks() drains tasks between fv_inflight_exit()
	 *     and their final RET instruction before unpatching stubs and freeing .text.
	 */
	fv_rollback_all_sites();
	fv_synchronize_rcu_tasks();

	while ((inflight = fv_inflight_sum()) != 0) {
		if (wait_ms == 1000U)
			pr_info("waiting for %ld in-flight VFS hook(s) to finish before unload\n",
				inflight);
		msleep(10);
		wait_ms += 10U;
	}

	fv_synchronize_rcu_tasks();
	fv_veneer_pool_unpatch();
	fv_unpatch_all_orig_stubs();
	fv_policy_destroy_all();
	WRITE_ONCE(fv_backend_type, FV_BACKEND_NONE);
	pr_info("unloaded cleanly (drained in %u ms)\n", wait_ms);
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
MODULE_DESCRIPTION("Kernel VFS/FUSE storage visibility policy engine");
MODULE_VERSION("0.1.9");
