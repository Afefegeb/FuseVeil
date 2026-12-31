/* SPDX-License-Identifier: Apache-2.0 */
#define FVCTL_HOST_TEST
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../tools/fvctl.c"

static void test_unicode_exact(void)
{
	char out[256];
	bool had_ign = false;
	size_t n;
	bool is_pub = false;
	const char *rel = NULL;
	size_t rel_len = 0;

	/* Strip ZWSP, ZWJ, BOM, U+E0001 + casefold + slash normalization */
	const char *spoof = "/M\xE2\x80\x8B" "T\xE2\x80\x8D" "2//\xEF\xBB\xBF" "Sub\xF3\xA0\x80\x81/";
	n = fv_canonicalize_str(spoof, strlen(spoof), out, sizeof(out), true, true, true, &had_ign);
	assert(had_ign == true);
	assert(n == 7);
	assert(strcmp(out, "mt2/sub") == 0);

	/* Preserve valid non-ASCII CJK characters */
	const char *cjk = "Download/\xE6\xB5\x8B\xE8\xAF\x95";
	had_ign = false;
	n = fv_canonicalize_str(cjk, strlen(cjk), out, sizeof(out), true, true, true, &had_ign);
	assert(had_ign == false);
	assert(strcmp(out, "download/\xE6\xB5\x8B\xE8\xAF\x95") == 0);

	/* Reject overlong UTF-8 as ignorable (must not panic or skip valid bytes) */
	const uint8_t overlong[2] = { 0xC0, 0xAF };
	uint32_t cp = 0;
	size_t w = 0;
	assert(!fv_decode_utf8_cp(overlong, 2, 0, &cp, &w));

	/* Storage root extraction */
	assert(fv_extract_storage_root("/storage/emulated/0/MT2", 23, &is_pub, &rel, &rel_len));
	assert(!is_pub && rel_len == 3 && memcmp(rel, "MT2", 3) == 0);

	assert(fv_extract_storage_root("/storage/emulated/0", 19, &is_pub, &rel, &rel_len));
	assert(!is_pub && rel_len == 0);

	assert(fv_extract_storage_root("/storage/emulated/999/Download/private", 38, &is_pub, &rel, &rel_len));
	assert(!is_pub && rel_len == 16 && memcmp(rel, "Download/private", 16) == 0);

	assert(fv_extract_storage_root("/sdcard/xinhao", 14, &is_pub, &rel, &rel_len));
	assert(!is_pub && rel_len == 6 && memcmp(rel, "xinhao", 6) == 0);

	assert(fv_extract_storage_root("/mnt/user/0/emulated/0/su", 25, &is_pub, &rel, &rel_len));
	assert(!is_pub && rel_len == 2 && memcmp(rel, "su", 2) == 0);

	assert(fv_extract_storage_root("/mnt/pass_through/0/emulated/0/MT2", 34, &is_pub, &rel, &rel_len));
	assert(!is_pub && rel_len == 3 && memcmp(rel, "MT2", 3) == 0);

	assert(fv_extract_storage_root("/storage/1A2B-3c4d/Secret", 25, &is_pub, &rel, &rel_len));
	assert(is_pub && rel_len == 6 && memcmp(rel, "Secret", 6) == 0);

	assert(!fv_extract_storage_root("/data/local/tmp/MT2", 19, &is_pub, &rel, &rel_len));
	assert(!fv_extract_storage_root("/storage/not-a-vol/MT2", 22, &is_pub, &rel, &rel_len));
}

static void test_policy_compile_and_match(void)
{
	static const char ini[] =
		"enabled=1\n"
		"hide_all_root=0\n"
		"hide_all_public=0\n"
		"unicode_android_guard=1\n"
		"casefold_match=1\n"
		"strip_ignorables=1\n"
		"mutation_guard=1\n"
		"\n"
		"[exempt_root]\n"
		"Android\n"
		"DCIM\n"
		"Download\n"
		"\n"
		"[global_targets]\n"
		"su\n"
		"Download/private\n"
		"\n"
		"[global_uids]\n"
		"10234\n"
		"\n"
		"[uid:10234]\n"
		"MT2\n"
		"xinhao\n"
		"\n"
		"[uid:10500]\n"
		"@hide_all_root\n";

	uint8_t blob[16384];
	uint32_t blob_sz = 0;
	struct fv_policy_view view;

	assert(fv_compile_ini_to_blob(ini, strlen(ini), blob, sizeof(blob), &blob_sz) == 0);
	assert(fv_policy_init_view(&view, blob, blob_sz) == 0);
	assert(view.hdr->rule_count == 2);

	/* Root UID 0 is unrestricted */
	assert(fv_policy_match_abspath(&view, 0, "/storage/emulated/0/MT2", 23) == FV_MATCH_NONE);

	/* UID 10234: exact vs descendant, global + app-specific, casefold + ZWSP */
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/MT2", 23) == FV_MATCH_EXACT);
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/mt2/sub/a.txt", 33) == FV_MATCH_DESCENDANT);
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/m\xE2\x80\x8B" "t2", 26) == FV_MATCH_EXACT);
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/su", 22) == FV_MATCH_EXACT);

	/* Nested relative path: parent visible, target exact, child descendant */
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/Download", 28) == FV_MATCH_NONE);
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/Download/private", 36) == FV_MATCH_EXACT);
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/DOWNLOAD/pri\xE2\x80\x8D" "vate/doc.pdf", 47) == FV_MATCH_DESCENDANT);
	assert(fv_policy_match_abspath(&view, 10234, "/storage/emulated/0/Documents/private", 37) == FV_MATCH_NONE);

	/* Multi-user work profile / dual app UID (999 * 100000 + 10234) inherits appId 10234 rule */
	assert(fv_policy_match_abspath(&view, 99910234, "/storage/emulated/999/MT2", 25) == FV_MATCH_EXACT);

	/* Dirent filtering */
	assert(!fv_policy_should_hide_dirent(&view, 10234, false, "", 0, ".", 1));
	assert(!fv_policy_should_hide_dirent(&view, 10234, false, "", 0, "..", 2));
	assert(fv_policy_should_hide_dirent(&view, 10234, false, "", 0, "MT2", 3));
	assert(!fv_policy_should_hide_dirent(&view, 10234, false, "", 0, "Download", 8));
	assert(fv_policy_should_hide_dirent(&view, 10234, false, "Download", 8, "private", 7));
	assert(!fv_policy_should_hide_dirent(&view, 10234, false, "Documents", 9, "private", 7));

	/* Hide-all root mode for UID 10500 */
	assert(fv_policy_match_abspath(&view, 10500, "/storage/emulated/0/DCIM", 24) == FV_MATCH_NONE);
	assert(fv_policy_match_abspath(&view, 10500, "/storage/emulated/0/RandomDir", 29) == FV_MATCH_EXACT);
	assert(fv_policy_match_abspath(&view, 10500, "/storage/emulated/0/RandomDir/file", 34) == FV_MATCH_DESCENDANT);

	/* Unicode Android/data & Android/obb guard applies even to unruled app UID 10999 */
	assert(fv_policy_match_abspath(&view, 10999, "/storage/emulated/0/Android/data/com.self", 41) == FV_MATCH_NONE);
	assert(fv_policy_match_abspath(&view, 10999, "/storage/emulated/0/And\xE2\x80\x8D" "roid/data/com.other", 45) == FV_MATCH_UNICODE_GUARD);
	assert(fv_policy_match_abspath(&view, 10999, "/storage/emulated/0/Android/o\xE2\x80\x8B" "bb/com.other", 44) == FV_MATCH_UNICODE_GUARD);

	/* Long-path padding (> 512 bytes) with ZWSP and deep subpaths must still be caught */
	{
		char padded[1024];
		size_t pos = 0;
		int k;

		memcpy(padded + pos, "/storage/emulated/0/And", 23);
		pos += 23;
		for (k = 0; k < 200; k++) {
			memcpy(padded + pos, "\xE2\x80\x8B", 3);
			pos += 3;
		}
		memcpy(padded + pos, "roid/data/com.hidden", 20);
		pos += 20;
		padded[pos] = '\0';
		assert(pos > 600);
		assert(fv_policy_match_abspath(&view, 10999, padded, pos) == FV_MATCH_UNICODE_GUARD);

		/* Deep subpath (> 600 bytes) under hidden target MT2 */
		pos = 0;
		memcpy(padded + pos, "/storage/emulated/0/MT2/", 24);
		pos += 24;
		for (k = 0; k < 600; k++)
			padded[pos++] = 'a';
		padded[pos] = '\0';
		assert(fv_policy_match_abspath(&view, 10234, padded, pos) == FV_MATCH_DESCENDANT);

		/* Parent directory st_nlink fast predicate */
		assert(fv_policy_dir_may_hide_children(&view, 10234, false, "", 0) == true);
		assert(fv_policy_dir_may_hide_children(&view, 10234, false, "Download", 8) == true);
		assert(fv_policy_dir_may_hide_children(&view, 10234, false, "DCIM", 4) == false);
		assert(fv_policy_dir_may_hide_children(&view, 10500, false, "", 0) == true);
		assert(fv_policy_dir_may_hide_children(&view, 10999, false, "", 0) == false);
	}

	/* Malformed blob rejection */
	blob[0] ^= 0xff;
	assert(fv_policy_init_view(&view, blob, blob_sz) != 0);

	/* UNICODE_ANDROID_GUARD must stay effective even when strip_ignorables=0 & casefold_match=0 */
	{
		static const char ini_decoupled[] =
			"enabled=1\n"
			"unicode_android_guard=1\n"
			"casefold_match=0\n"
			"strip_ignorables=0\n";
		uint8_t blob2[4096];
		uint32_t blob2_sz = 0;
		struct fv_policy_view view2;

		assert(fv_compile_ini_to_blob(ini_decoupled, strlen(ini_decoupled),
					      blob2, sizeof(blob2), &blob2_sz) == 0);
		assert(fv_policy_init_view(&view2, blob2, blob2_sz) == 0);
		assert(fv_policy_match_abspath(&view2, 10999,
			"/storage/emulated/0/And\xE2\x80\x8D" "roid/data/com.other", 45) == FV_MATCH_UNICODE_GUARD);
		assert(fv_policy_match_abspath(&view2, 10999,
			"/storage/emulated/0/ANDROID/o\xE2\x80\x8B" "bb/com.other", 44) == FV_MATCH_UNICODE_GUARD);
		assert(fv_policy_match_abspath(&view2, 10999,
			"/storage/emulated/0/Android/data/com.self", 41) == FV_MATCH_NONE);
	}
}

int main(void)
{
	test_unicode_exact();
	test_policy_compile_and_match();

	/* Guard against C hex-escape greediness on FV_CTL_MAGIC_PATH */
	assert(sizeof(FV_CTL_MAGIC_PATH) - 1 == FV_CTL_MAGIC_PATH_LEN);
	assert(FV_CTL_MAGIC_PATH_LEN == 7U);
	assert(FV_CTL_MAGIC_PATH[0] == '/');
	assert(FV_CTL_MAGIC_PATH[1] == '\x01');
	assert(strcmp(FV_CTL_MAGIC_PATH + 2, "fvctl") == 0);

	printf("[PASS] test_policy_and_unicode: all assertions passed!\n");
	return 0;
}
