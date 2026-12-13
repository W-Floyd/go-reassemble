// hdp_sais32 and hdp_sais64 stand in for HDiffPatch's divsufsort and divsufsort64
// (up_suffix_string.cpp). A text has one suffix array, so patches are unchanged; libsais
// builds it about 2.7 times faster on one thread than divsufsort on one, and faster on one
// than divsufsort on eight. Its own threads need OpenMP, which the static builds lack.
#include <stdint.h>
#include "libsais/libsais.h"
#include "libsais/libsais64.h"

int32_t hdp_sais32(const uint8_t *t, int32_t *sa, int32_t n, int threads) {
	(void)threads;
	return libsais(t, sa, n, 0, 0) == 0 ? 0 : -1;
}

int32_t hdp_sais64(const uint8_t *t, int64_t *sa, int64_t n, int threads) {
	(void)threads;
	return libsais64(t, sa, n, 0, 0) == 0 ? 0 : -1;
}
