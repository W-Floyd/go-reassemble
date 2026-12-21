#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *ptr; size_t len; } pf_buf;
typedef struct PfAnalyzer pf_analyzer;
typedef struct PfRecreator pf_recreator;
typedef struct PfParams pf_params;

// Functions returning int return 0 on success; otherwise *err holds a message. Free every
// returned buffer with pf_free.

// verify: each chunk is recompressed as recreation would and compared with the stream.
// parallel: a chunk's prediction is spread across a thread a core.
pf_analyzer *pf_analyzer_new(size_t chunk_plain, int verify, int parallel);
// The parameters a's first chunk estimated, NULL before it has analyzed one: a copy, for
// pf_analyzer_resume while a goes on. Free with pf_params_free.
pf_params *pf_analyzer_params(const pf_analyzer *a);
void pf_params_free(pf_params *p);
// An analyzer at a block boundary mid-stream, predicting with params: dict is the plain
// text before (its last 32 KiB matter), position bytes into the stream's, and the data fed
// next starts with the byte holding the boundary, skip_bits (0-7) into it. Warm it before
// its first feed.
pf_analyzer *pf_analyzer_resume(const pf_params *params, size_t chunk_plain, int verify,
                                int parallel, const uint8_t *dict, size_t dict_len,
                                uint64_t position, uint32_t skip_bits);
// Parses data, the blocks from the resume point to the boundary the first chunk fed
// starts at (data ends with the byte holding it), and fills the predictor from them; they
// must inflate to at least 33 KiB unless they start the stream. *consumed is where the
// chunk starts, pf_analyzer_skip_bits into the byte.
int pf_analyzer_warm(pf_analyzer *a, const uint8_t *data, size_t len, size_t *consumed,
                     pf_buf *err);
// How far into the byte after the last chunk's compressed data the stream has been read.
uint32_t pf_analyzer_skip_bits(const pf_analyzer *a);
// Returns 2, setting nothing, when data holds no whole deflate block: pass more; 3 when one
// block holds more plain text than a chunk.
// *plain is lent: valid until the next call on a.
int pf_analyzer_feed(pf_analyzer *a, const uint8_t *data, size_t len, pf_buf *corrections,
                     const uint8_t **plain, size_t *plain_len, size_t *consumed, int *done,
                     pf_buf *err);
// Waits for the checks of the chunks fed so far; a chunk's check otherwise fails the next
// call, and the call that ends the stream waits for all.
int pf_analyzer_finish(pf_analyzer *a, pf_buf *err);
void pf_analyzer_free(pf_analyzer *a);

pf_recreator *pf_recreator_new(size_t plain_limit, int parallel);
// A recreator resuming at a chunk boundary mid-stream, in *r. first is the stream's first
// chunk's corrections, for its parameters; lead the plain text ending at the chunk's plain
// start, position (its last 32 KiB matter, all of it if shorter); boundary the stream's byte
// holding the chunk's first bit, skip_bits (0-7) of whose low bits belong to the chunk
// before. Its output starts with that byte, those bits filled in. Returns 2, setting *r to
// NULL, for a stream not position-determined: one only recreated from its start.
int pf_recreator_resume(size_t plain_limit, int parallel, const uint8_t *first,
                        size_t first_len, const uint8_t *lead, size_t lead_len,
                        uint64_t position, uint8_t boundary, uint32_t skip_bits,
                        pf_recreator **r, pf_buf *err);
// *out is the stream recreated so far and not yet returned: it lags the chunks fed.
int pf_recreator_feed(pf_recreator *r, const uint8_t *plain, size_t plain_len,
                      const uint8_t *corr, size_t corr_len, pf_buf *out, pf_buf *err);
// *out is the rest of the stream, once every chunk fed is recreated.
int pf_recreator_finish(pf_recreator *r, pf_buf *out, pf_buf *err);
void pf_recreator_free(pf_recreator *r);

void pf_free(pf_buf b);

// The bytes preflate-rs holds allocated now, across every analyzer and recreator.
size_t pf_live(void);
