// hdp_sais32 and hdp_sais64 stand in for HDiffPatch's divsufsort and divsufsort64
// (up_suffix_string.cpp). A text has one suffix array, so patches are unchanged. On a 108 MB
// base on the 40-core server, divsufsort took 6.9s on 8 threads, libsais 3.4s (7.7s on one).
// libsais and the OpenMP runtime it threads with are archives omp/build.sh builds.
#define LIBSAIS_OPENMP
#include <stdint.h>
#include <stdlib.h>
#include "libsais/libsais.h"
#include "libsais/libsais64.h"

int32_t hdp_sais32(const uint8_t *t, int32_t *sa, int32_t n, int threads) {
	return libsais_omp(t, sa, n, 0, 0, threads) == 0 ? 0 : -1;
}

int32_t hdp_sais64(const uint8_t *t, int64_t *sa, int64_t n, int threads) {
	return libsais64_omp(t, sa, n, 0, 0, threads) == 0 ? 0 : -1;
}

extern void kmp_set_defaults(char const *);

// hdp_omp_init has OpenMP's idle threads spin 1ms, not 200ms, after a parallel region, unless
// KMP_BLOCKTIME says otherwise: with several diffs at once the spinning (sched_yield) took 29%
// of a pack's CPU. 1ms cut a diff's CPU 12% at the same speed; 0 cut it 20% but slowed some
// diffs by half, waking threads. It must run before OpenMP starts.
void hdp_omp_init(void) {
	if (!getenv("KMP_BLOCKTIME")) kmp_set_defaults("KMP_BLOCKTIME=1");
}
