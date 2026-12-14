#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rgz rgz;

// Opens a raw deflate stream of size bytes, read through rgzGoRead on handle h, decoded on
// threads threads (0: one per core) in chunks of about chunk compressed bytes. NULL, with
// a message in err, on failure.
rgz *rgz_open(uintptr_t h, uint64_t size, size_t threads, uint64_t chunk, char *err, size_t errcap);
// Reads up to n bytes of plain text into buf: how many, 0 at the end, -1 on error.
int64_t rgz_read(rgz *r, void *buf, size_t n, char *err, size_t errcap);
// Copies up to cap of the block boundaries confirmed so far, ascending: bit offsets into the
// deflate stream and the plain text offsets they start at. Returns how many there are.
size_t rgz_checkpoints(rgz *r, uint64_t *bits, uint64_t *plain, size_t cap);
void rgz_close(rgz *r);

#ifdef __cplusplus
}
#endif
