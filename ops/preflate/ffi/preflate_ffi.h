#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *ptr; size_t len; } pf_buf;
typedef struct PfAnalyzer pf_analyzer;
typedef struct PfRecreator pf_recreator;

// Functions returning int return 0 on success; otherwise *err holds a message. Free every
// returned buffer with pf_free.

pf_analyzer *pf_analyzer_new(size_t chunk_plain);
// Returns 2, setting nothing, when data holds no whole deflate block: pass more; 3 when one
// block holds more plain text than a chunk.
// *plain is lent: valid until the next call on a.
int pf_analyzer_feed(pf_analyzer *a, const uint8_t *data, size_t len, pf_buf *corrections,
                     const uint8_t **plain, size_t *plain_len, size_t *consumed, int *done,
                     pf_buf *err);
void pf_analyzer_free(pf_analyzer *a);

pf_recreator *pf_recreator_new(size_t plain_limit, int parallel);
// *out is the stream recreated so far and not yet returned: it lags the chunks fed.
int pf_recreator_feed(pf_recreator *r, const uint8_t *plain, size_t plain_len,
                      const uint8_t *corr, size_t corr_len, pf_buf *out, pf_buf *err);
// *out is the rest of the stream, once every chunk fed is recreated.
int pf_recreator_finish(pf_recreator *r, pf_buf *out, pf_buf *err);
void pf_recreator_free(pf_recreator *r);

void pf_free(pf_buf b);
