/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include "../core/kernel/ksh_arm64_patch.h"

int main(int argc, char **argv)
{
	uint32_t veneer[KSH_VENEER_SLOT_INSNS];
	const uint64_t target = 0xffffffc081234568ULL;
	const uint64_t relay_pc = 0xffffffc008001018ULL;
	const uint64_t orig_target = 0xffffffc008004000ULL;
	uint32_t b_fwd, bl_bwd, b_oob;

	ksh_arm64_build_veneer(veneer, target);
	assert(veneer[0] == KSH_AARCH64_BTI_C);
	assert(veneer[5] == KSH_AARCH64_BR_X16);
	assert(ksh_arm64_build_return_relay(&veneer[6], relay_pc, orig_target));
	assert(veneer[6] == KSH_AARCH64_BTI_C);
	assert(ksh_aarch64_is_b(veneer[7]) && !ksh_aarch64_is_bl(veneer[7]));
	assert((int64_t)(relay_pc + 4ULL) + ksh_aarch64_branch_offset(veneer[7]) == (int64_t)orig_target);

	/* Verify movz/movk 16-bit chunks in x16 */
	assert(((veneer[1] >> 5) & 0xffffU) == 0x4568U);
	assert(((veneer[2] >> 5) & 0xffffU) == 0x8123U);
	assert(((veneer[3] >> 5) & 0xffffU) == 0xffc0U);
	assert(((veneer[4] >> 5) & 0xffffU) == 0xffffU);

	/* Verify branch encode & decode round-trip */
	b_fwd = ksh_aarch64_encode_branch(0xffffffc008001000ULL, 0xffffffc008002020ULL, false);
	assert(ksh_aarch64_is_b(b_fwd) && !ksh_aarch64_is_bl(b_fwd));
	assert(ksh_aarch64_branch_offset(b_fwd) == 0x1020);

	bl_bwd = ksh_aarch64_encode_branch(0xffffffc008005000ULL, 0xffffffc008001000ULL, true);
	assert(ksh_aarch64_is_bl(bl_bwd) && !ksh_aarch64_is_b(bl_bwd));
	assert(ksh_aarch64_branch_offset(bl_bwd) == -0x4000);

	/* Out-of-range (+/-128MB) must fail cleanly */
	b_oob = ksh_aarch64_encode_branch(0xffffffc008000000ULL, 0xffffffc018000000ULL, true);
	assert(b_oob == 0U);
	assert(!ksh_arm64_build_return_relay(&veneer[6], 0xffffffc008000000ULL, 0xffffffc020000000ULL));

	/* Rebuild valid relay before writing disassembly binary */
	assert(ksh_arm64_build_return_relay(&veneer[6], relay_pc, orig_target));

	if (argc >= 2) {
		FILE *fp = fopen(argv[1], "wb");
		assert(fp != NULL);
		fwrite(veneer, sizeof(uint32_t), KSH_VENEER_SLOT_INSNS, fp);
		fwrite(&b_fwd, sizeof(uint32_t), 1, fp);
		fwrite(&bl_bwd, sizeof(uint32_t), 1, fp);
		fclose(fp);
	}

	printf("[PASS] test_arm64_veneer: encoding & range assertions passed!\n");
	return 0;
}
