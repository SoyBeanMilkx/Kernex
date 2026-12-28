#include "user.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

int kx_user_decompress_gz(
	const uint8_t *gz_buf, size_t gz_len, uint8_t **out_buf, size_t *out_len) {
	if (!gz_buf || gz_len < 10U || !out_buf || !out_len)
		return -EINVAL;

	*out_buf = NULL;
	*out_len = 0;

	z_stream zs;
	memset(&zs, 0, sizeof(zs));
	zs.next_in = (Bytef *)(uintptr_t)gz_buf;
	zs.avail_in = (uInt)gz_len;

	if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK)
		return -EINVAL;

	int rc = 0;
	uint8_t *buf = NULL;
	size_t final_len = 0;
	size_t cap = gz_len * 4U;
	if (cap < 65536U)
		cap = 65536U;
	if (cap > KX_GZ_MAX_OUTPUT_SIZE)
		cap = KX_GZ_MAX_OUTPUT_SIZE;

	buf = (uint8_t *)malloc(cap);
	if (!buf) {
		rc = -ENOMEM;
		goto out;
	}

	int zrc = Z_OK;
	while (zrc != Z_STREAM_END) {
		if (zs.total_out >= cap) {
			if (cap >= KX_GZ_MAX_OUTPUT_SIZE) {
				rc = -EFBIG;
				goto out;
			}
			size_t new_cap = cap * 2U;
			if (new_cap > KX_GZ_MAX_OUTPUT_SIZE)
				new_cap = KX_GZ_MAX_OUTPUT_SIZE;
			uint8_t *nb = (uint8_t *)realloc(buf, new_cap);
			if (!nb) {
				rc = -ENOMEM;
				goto out;
			}
			buf = nb;
			cap = new_cap;
		}

		zs.next_out = buf + zs.total_out;
		zs.avail_out = (uInt)(cap - zs.total_out);

		zrc = inflate(&zs, Z_NO_FLUSH);
		if (zrc != Z_OK && zrc != Z_STREAM_END) {
			rc = -EINVAL;
			goto out;
		}
		if (zrc == Z_OK && zs.avail_in == 0 && zs.avail_out > 0) {
			rc = -EINVAL;
			goto out;
		}
	}

	final_len = (size_t)zs.total_out;
	if (final_len == 0) {
		rc = -EINVAL;
		goto out;
	}

	*out_buf = buf;
	*out_len = final_len;
	buf = NULL;

out:
	inflateEnd(&zs);
	free(buf);
	return rc;
}
