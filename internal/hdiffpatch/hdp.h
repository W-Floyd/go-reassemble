#ifndef HDP_H
#define HDP_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct hdp_patch {
	unsigned char *data;
	size_t size;
	void *vec; // owns data
} hdp_patch;

// Each returns 0, or -1 with a message in err.
int hdp_diff_mem(unsigned char *newp, size_t newn, unsigned char *oldp, size_t oldn,
		int level, int dict_bits, int match_score, size_t block, int threads,
		hdp_patch *out, char *err, size_t errcap);
// hdp_diff_stream reads both inputs through hdpGoRead; out NULL only counts the patch.
int hdp_diff_stream(uintptr_t newh, uint64_t newn, uintptr_t oldh, uint64_t oldn,
		int level, int dict_bits, size_t block, hdp_patch *out, uint64_t *size,
		char *err, size_t errcap);
void hdp_patch_free(hdp_patch *p);
// A zstd encoder that only measures what it would write, fed in pieces.
void *hdp_zstd_new(int level, int window_log, uint64_t pledged, int workers);
int hdp_zstd_feed(void *ctx, const unsigned char *p, size_t n, int end, uint64_t *size);
void hdp_zstd_free(void *ctx);

typedef struct hdp_info {
	uint64_t new_size, old_size, uncompressed_size, compressed_size, cover_count, step_mem;
	char compress_type[272];
} hdp_info;

int hdp_patch_stream(uintptr_t oldh, uint64_t oldn, uintptr_t diffh, uint64_t diffn,
		uintptr_t outh, uint64_t newn, size_t io_cache, uint64_t max_step,
		hdp_info *info, char *err, size_t errcap);

extern int hdp_huge;
void hdp_omp_init(void);
void hdp_hugepages(void *p, size_t n);

#ifdef __cplusplus
}
#endif
#endif
