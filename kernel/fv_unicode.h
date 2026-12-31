// SPDX-License-Identifier: GPL-2.0-only
/*
 * Unicode 12.1 Default_Ignorable_Code_Point canonicalization and Android
 * shared storage root extraction (stack-only, zero heap allocations).
 *
 * Unicode 12.1 Default_Ignorable_Code_Point table aligned with Linux kernel
 * fs/unicode/mkutf8data.c and XiaoTong6666/FuseHide UnicodePolicy (Apache-2.0).
 *
 * Copyright (C) 2026-2027 FuseVeil Contributors
 */

#ifndef _FV_UNICODE_H
#define _FV_UNICODE_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#elif !defined(FV_FREESTANDING)
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

static inline bool fv_is_default_ignorable_cp(uint32_t cp)
{
	return cp == 0x00ADU || cp == 0x034FU || cp == 0x061CU ||
	       (0x115FU <= cp && cp <= 0x1160U) ||
	       (0x17B4U <= cp && cp <= 0x17B5U) ||
	       (0x180BU <= cp && cp <= 0x180EU) ||
	       (0x200BU <= cp && cp <= 0x200FU) ||
	       (0x202AU <= cp && cp <= 0x202EU) ||
	       (0x2060U <= cp && cp <= 0x206FU) ||
	       cp == 0x3164U ||
	       (0xFE00U <= cp && cp <= 0xFE0FU) ||
	       cp == 0xFEFFU ||
	       cp == 0xFFA0U ||
	       (0xFFF0U <= cp && cp <= 0xFFF8U) ||
	       (0x1BCA0U <= cp && cp <= 0x1BCA3U) ||
	       (0x1D173U <= cp && cp <= 0x1D17AU) ||
	       (0xE0000U <= cp && cp <= 0xE0FFFU);
}

static inline uint8_t fv_ascii_tolower(uint8_t c)
{
	return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static inline bool fv_decode_utf8_cp(const uint8_t *data, size_t len, size_t idx,
				     uint32_t *cp_out, size_t *width_out)
{
	uint8_t b0, b1, b2, b3;

	if (idx >= len)
		return false;

	b0 = data[idx];
	if (b0 < 0x80U) {
		*cp_out = b0;
		*width_out = 1;
		return true;
	}

	if (idx + 1 >= len)
		return false;

	if (b0 < 0xE0U) {
		if (b0 <= 0xC1U)
			return false; /* overlong */
		b1 = data[idx + 1];
		if ((b1 ^ 0x80U) >= 0x40U)
			return false;
		*cp_out = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(b1 & 0x3FU);
		*width_out = 2;
		return true;
	}

	if (b0 < 0xF0U) {
		if (idx + 2 >= len)
			return false;
		b1 = data[idx + 1];
		if (b0 == 0xE0U && b1 < 0xA0U)
			return false; /* overlong */
		if (b0 == 0xEDU && b1 >= 0xA0U)
			return false; /* surrogate */
		if ((b1 ^ 0x80U) >= 0x40U)
			return false;
		b2 = data[idx + 2];
		if ((b2 ^ 0x80U) >= 0x40U)
			return false;
		*cp_out = ((uint32_t)(b0 & 0x0FU) << 12) |
			  ((uint32_t)(b1 & 0x3FU) << 6) |
			  (uint32_t)(b2 & 0x3FU);
		*width_out = 3;
		return true;
	}

	if (b0 >= 0xF5U || idx + 3 >= len)
		return false;

	b1 = data[idx + 1];
	if (b0 == 0xF0U && b1 < 0x90U)
		return false; /* overlong */
	if (b0 == 0xF4U && b1 >= 0x90U)
		return false; /* > U+10FFFF */
	if ((b1 ^ 0x80U) >= 0x40U)
		return false;

	b2 = data[idx + 2];
	if ((b2 ^ 0x80U) >= 0x40U)
		return false;

	b3 = data[idx + 3];
	if ((b3 ^ 0x80U) >= 0x40U)
		return false;

	*cp_out = ((uint32_t)(b0 & 0x07U) << 18) |
		  ((uint32_t)(b1 & 0x3FU) << 12) |
		  ((uint32_t)(b2 & 0x3FU) << 6) |
		  (uint32_t)(b3 & 0x3FU);
	*width_out = 4;
	return true;
}

/*
 * Canonicalize a relative path or single entry name into dst[0..dst_cap-1]:
 * - Optionally strips Unicode 12.1 Default_Ignorable_Code_Point sequences
 * - Optionally applies ASCII lowercase folding
 * - Strips leading/trailing '/' and collapses consecutive '/' when normalize_slashes=true
 *
 * Returns written length (excluding NUL), or (size_t)-1 if dst_cap is exceeded.
 * Sets *had_ignorable_out = true if any default-ignorable code point was encountered.
 */
static inline size_t fv_canonicalize_str_ex(const char *src, size_t src_len,
					    char *dst, size_t dst_cap,
					    bool strip_ignorable, bool casefold,
					    bool normalize_slashes,
					    bool *had_ignorable_out,
					    bool *truncated_out)
{
	const uint8_t *in = (const uint8_t *)src;
	size_t i = 0;
	size_t out_len = 0;
	bool prev_slash = false;
	bool had_ign = false;
	bool trunc = false;

	if (had_ignorable_out)
		*had_ignorable_out = false;
	if (truncated_out)
		*truncated_out = false;
	if (!dst || dst_cap == 0)
		return (size_t)-1;

	while (i < src_len) {
		uint8_t b0 = in[i];

		if (b0 < 0x80U) {
			uint8_t ch = casefold ? fv_ascii_tolower(b0) : b0;

			if (normalize_slashes && ch == '/') {
				if (out_len == 0 || prev_slash) {
					i++;
					continue;
				}
				prev_slash = true;
			} else {
				prev_slash = false;
			}

			if (out_len + 1 >= dst_cap) {
				if (!truncated_out)
					return (size_t)-1;
				trunc = true;
				break;
			}
			dst[out_len++] = (char)ch;
			i++;
			continue;
		}

		if (strip_ignorable) {
			uint32_t cp = 0;
			size_t w = 0;

			if (fv_decode_utf8_cp(in, src_len, i, &cp, &w)) {
				if (fv_is_default_ignorable_cp(cp)) {
					had_ign = true;
					i += w;
					continue;
				}
				if (out_len + w >= dst_cap) {
					if (!truncated_out)
						return (size_t)-1;
					trunc = true;
					break;
				}
				memcpy(dst + out_len, in + i, w);
				out_len += w;
				prev_slash = false;
				i += w;
				continue;
			}
		}

		/* Non-ignorable raw byte (or invalid UTF-8 fallback) */
		if (out_len + 1 >= dst_cap) {
			if (!truncated_out)
				return (size_t)-1;
			trunc = true;
			break;
		}
		dst[out_len++] = (char)b0;
		prev_slash = false;
		i++;
	}

	if (normalize_slashes) {
		while (out_len > 0 && dst[out_len - 1] == '/')
			out_len--;
	}

	dst[out_len] = '\0';
	if (had_ignorable_out)
		*had_ignorable_out = had_ign;
	if (truncated_out)
		*truncated_out = trunc;
	return out_len;
}

static inline size_t fv_canonicalize_str(const char *src, size_t src_len,
					 char *dst, size_t dst_cap,
					 bool strip_ignorable, bool casefold,
					 bool normalize_slashes,
					 bool *had_ignorable_out)
{
	return fv_canonicalize_str_ex(src, src_len, dst, dst_cap,
				      strip_ignorable, casefold,
				      normalize_slashes, had_ignorable_out, NULL);
}

static inline bool fv_is_hex_digit(char c)
{
	return (c >= '0' && c <= '9') ||
	       (c >= 'a' && c <= 'f') ||
	       (c >= 'A' && c <= 'F');
}

static inline bool fv_is_public_volume_id(const char *s, size_t rem_len)
{
	size_t i;

	if (rem_len < 9)
		return false;
	for (i = 0; i < 9; i++) {
		if (i == 4) {
			if (s[i] != '-')
				return false;
		} else if (!fv_is_hex_digit(s[i])) {
			return false;
		}
	}
	return rem_len == 9 || s[9] == '/';
}

static inline size_t fv_skip_digits(const char *s, size_t len)
{
	size_t i = 0;

	while (i < len && s[i] >= '0' && s[i] <= '9')
		i++;
	return i;
}

/*
 * Check if `path` falls under an Android shared storage root:
 *   Primary emulated storage (is_public = false):
 *     /storage/emulated/<uid>[/...]
 *     /sdcard[/...]
 *     /storage/self/primary[/...]
 *     /mnt/{user,pass_through,installer,androidwritable}/<uid>/emulated/<uid>[/...]
 *   Public removable storage (is_public = true):
 *     /storage/XXXX-XXXX[/...]
 *     /mnt/{user,pass_through,installer,androidwritable}/<uid>/XXXX-XXXX[/...]
 *
 * On match, returns true and sets *rel_out / *rel_len_out to the path suffix
 * relative to the volume root (empty string "" if path is the root itself).
 */
static inline bool fv_extract_storage_root(const char *path, size_t path_len,
					   bool *is_public_out,
					   const char **rel_out, size_t *rel_len_out)
{
	size_t pos = 0;

	if (!path || path_len == 0 || path[0] != '/')
		return false;

	/* Fast prefix check: /storage/... */
	if (path_len >= 9 && memcmp(path, "/storage/", 9) == 0) {
		const char *p = path + 9;
		size_t rem = path_len - 9;

		/* /storage/emulated/<user_id>[/...] */
		if (rem >= 10 && memcmp(p, "emulated/", 9) == 0) {
			size_t d = fv_skip_digits(p + 9, rem - 9);

			if (d > 0) {
				size_t after = 9 + d;

				if (after == rem || p[after] == '/') {
					if (is_public_out)
						*is_public_out = false;
					if (after == rem) {
						*rel_out = path + path_len;
						*rel_len_out = 0;
					} else {
						*rel_out = p + after + 1;
						*rel_len_out = rem - after - 1;
					}
					return true;
				}
			}
			return false;
		}

		/* /storage/self/primary[/...] */
		if (rem >= 12 && memcmp(p, "self/primary", 12) == 0 &&
		    (rem == 12 || p[12] == '/')) {
			if (is_public_out)
				*is_public_out = false;
			if (rem == 12) {
				*rel_out = path + path_len;
				*rel_len_out = 0;
			} else {
				*rel_out = p + 13;
				*rel_len_out = rem - 13;
			}
			return true;
		}

		/* /storage/XXXX-XXXX[/...] */
		if (fv_is_public_volume_id(p, rem)) {
			if (is_public_out)
				*is_public_out = true;
			if (rem == 9) {
				*rel_out = path + path_len;
				*rel_len_out = 0;
			} else {
				*rel_out = p + 10;
				*rel_len_out = rem - 10;
			}
			return true;
		}
		return false;
	}

	/* /sdcard[/...] */
	if (path_len >= 7 && memcmp(path, "/sdcard", 7) == 0 &&
	    (path_len == 7 || path[7] == '/')) {
		if (is_public_out)
			*is_public_out = false;
		if (path_len == 7) {
			*rel_out = path + path_len;
			*rel_len_out = 0;
		} else {
			*rel_out = path + 8;
			*rel_len_out = path_len - 8;
		}
		return true;
	}

	/* /mnt/{user,pass_through,installer,androidwritable}/<u_id>/{emulated/<u_id>,XXXX-XXXX}[/...] */
	if (path_len >= 10 && memcmp(path, "/mnt/", 5) == 0) {
		const char *p = path + 5;
		size_t rem = path_len - 5;
		size_t d;

		if (rem >= 5 && memcmp(p, "user/", 5) == 0) {
			pos = 5;
		} else if (rem >= 13 && memcmp(p, "pass_through/", 13) == 0) {
			pos = 13;
		} else if (rem >= 10 && memcmp(p, "installer/", 10) == 0) {
			pos = 10;
		} else if (rem >= 16 && memcmp(p, "androidwritable/", 16) == 0) {
			pos = 16;
		} else {
			return false;
		}

		p += pos;
		rem -= pos;
		d = fv_skip_digits(p, rem);
		if (d == 0 || d >= rem || p[d] != '/')
			return false;

		p += d + 1;
		rem -= d + 1;

		if (rem >= 10 && memcmp(p, "emulated/", 9) == 0) {
			size_t d2 = fv_skip_digits(p + 9, rem - 9);

			if (d2 > 0) {
				size_t after = 9 + d2;

				if (after == rem || p[after] == '/') {
					if (is_public_out)
						*is_public_out = false;
					if (after == rem) {
						*rel_out = path + path_len;
						*rel_len_out = 0;
					} else {
						*rel_out = p + after + 1;
						*rel_len_out = rem - after - 1;
					}
					return true;
				}
			}
			return false;
		}

		if (fv_is_public_volume_id(p, rem)) {
			if (is_public_out)
				*is_public_out = true;
			if (rem == 9) {
				*rel_out = path + path_len;
				*rel_len_out = 0;
			} else {
				*rel_out = p + 10;
				*rel_len_out = rem - 10;
			}
			return true;
		}
	}

	return false;
}

#endif /* _FV_UNICODE_H */
