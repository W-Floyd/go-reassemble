#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t *ptr; size_t len; } pf_buf;

// Each returns 0 on success; otherwise *err holds a message. Free every returned buffer
// with pf_free.
int pf_analyze(const uint8_t *data, size_t len, size_t plain_limit,
               pf_buf *plain, pf_buf *corrections, size_t *consumed, pf_buf *err);
int pf_recreate(const uint8_t *plain, size_t plain_len, const uint8_t *corr, size_t corr_len,
                size_t plain_limit, pf_buf *out, pf_buf *err);
void pf_free(pf_buf b);
