// hdp_sais32 and hdp_sais64 stand in for HDiffPatch's divsufsort and divsufsort64
// (up_suffix_string.cpp). A text has one suffix array, so patches are unchanged. On a 108 MB
// base on the 40-core server, divsufsort took 6.9s on 8 threads, libsais 3.4s (7.7s on one).
// libsais and the OpenMP runtime it threads with are archives omp/build.sh builds.
#define LIBSAIS_OPENMP
#include <stdint.h>
#include "libsais/libsais.h"
#include "libsais/libsais64.h"

int32_t hdp_sais32(const uint8_t *t, int32_t *sa, int32_t n, int threads) {
	return libsais_omp(t, sa, n, 0, 0, threads) == 0 ? 0 : -1;
}

int32_t hdp_sais64(const uint8_t *t, int64_t *sa, int64_t n, int threads) {
	return libsais64_omp(t, sa, n, 0, 0, threads) == 0 ? 0 : -1;
}
