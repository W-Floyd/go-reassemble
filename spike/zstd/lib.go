package main

/*
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const void *src; size_t size, pos; } inbuf;
typedef struct { void *dst; size_t size, pos; } outbuf;
typedef struct {
	void *(*create)(void);
	size_t (*release)(void *);
	size_t (*set)(void *, int, int);
	size_t (*pledge)(void *, unsigned long long);
	size_t (*stream)(void *, outbuf *, inbuf *, int);
	size_t (*oneshot)(void *, void *, size_t, const void *, size_t);
	unsigned (*isError)(size_t);
	size_t (*frameSize)(const void *, size_t);
} lib;

static lib *load(const char *path) {
	void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (!h) return NULL;
	lib *l = calloc(1, sizeof *l);
	l->create = dlsym(h, "ZSTD_createCCtx");
	l->release = dlsym(h, "ZSTD_freeCCtx");
	l->set = dlsym(h, "ZSTD_CCtx_setParameter");
	l->pledge = dlsym(h, "ZSTD_CCtx_setPledgedSrcSize");
	l->stream = dlsym(h, "ZSTD_compressStream2");
	l->oneshot = dlsym(h, "ZSTD_compress2");
	l->isError = dlsym(h, "ZSTD_isError");
	l->frameSize = dlsym(h, "ZSTD_findFrameCompressedSize");
	if (!l->create || !l->set || !l->pledge || !l->stream || !l->oneshot) return NULL;
	return l;
}

// encode compresses src's first n bytes and returns how many bytes of want it gives before the
// first that differs, or -1 on an error. full: n is all of the frame, which is ended, and *exact
// says if the whole is the same. Otherwise it is flushed after n.
static long long encode(lib *l, const char *src, size_t n, unsigned long long total, const char *want,
		size_t wantn, int level, int wlog, int ldm, int workers, int checksum, int pledged, int oneshot,
		size_t chunk, int full, int *exact) {
	void *c = l->create();
	long long ok = 0;
	char *out = NULL;
	*exact = 0;
#define SET(k, v) if (l->isError(l->set(c, k, v))) { ok = -1; goto done; }
	SET(100, level)
	if (wlog) SET(101, wlog)
	if (ldm) SET(160, 1)
	SET(201, checksum)
	if (workers) SET(400, workers)
	if (oneshot) {
		size_t cap = n + n / 128 + 1024;
		out = malloc(cap);
		if (!pledged) SET(200, 0)
		size_t r = l->oneshot(c, out, cap, src, n);
		if (l->isError(r)) { ok = -1; goto done; }
		size_t m = r < wantn ? r : wantn;
		while ((size_t)ok < m && out[ok] == want[ok]) ok++;
		*exact = r == wantn && (size_t)ok == wantn;
		goto done;
	}
	if (pledged && l->isError(l->pledge(c, total))) { ok = -1; goto done; }
	size_t cap = 1 << 18;
	out = malloc(cap);
	size_t at = 0;
	for (;;) {
		size_t k = n - at < chunk ? n - at : chunk;
		inbuf in = { src + at, k, 0 };
		int last = at + k == n, op = !last ? 0 : full ? 2 : 1;
		size_t r;
		do {
			outbuf o = { out, cap, 0 };
			r = l->stream(c, &o, &in, op);
			if (l->isError(r)) { ok = -1; goto done; }
			for (size_t i = 0; i < o.pos; i++, ok++)
				if ((size_t)ok >= wantn || out[i] != want[ok]) goto done;
		} while (last ? r != 0 : in.pos < in.size);
		at += k;
		if (last) break;
	}
	*exact = full && (size_t)ok == wantn;
done:
	free(out);
	l->release(c);
	return ok;
}

// produce is encode without a file to compare with: all of src, into out.
static long long produce(lib *l, const char *src, size_t n, char *out, size_t cap, int level, int wlog,
		int ldm, int workers, int pledged, int oneshot, size_t chunk) {
	void *c = l->create();
	size_t r = l->set(c, 100, level);
	long long got = -1;
	if (!l->isError(r) && wlog) r = l->set(c, 101, wlog);
	if (!l->isError(r) && ldm) r = l->set(c, 160, 1);
	if (!l->isError(r) && workers) r = l->set(c, 400, workers);
	if (!l->isError(r) && oneshot) {
		r = l->oneshot(c, out, cap, src, n);
		if (!l->isError(r)) got = (long long)r;
	} else if (!l->isError(r)) {
		if (pledged) l->pledge(c, n);
		outbuf o = { out, cap, 0 };
		for (size_t at = 0;;) {
			size_t k = n - at < chunk ? n - at : chunk;
			inbuf in = { src + at, k, 0 };
			int last = at + k == n;
			do r = l->stream(c, &o, &in, last ? 2 : 0);
			while (!l->isError(r) && (last ? r != 0 : in.pos < in.size));
			if (l->isError(r)) break;
			at += k;
			if (last) { got = (long long)o.pos; break; }
		}
	}
	l->release(c);
	return got;
}
static size_t frameSize(lib *l, const void *p, size_t n) { size_t r = l->frameSize(p, n); return l->isError(r) ? 0 : r; }
*/
import "C"

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"
)

// Lib is one release of libzstd, built as a shared library.
type Lib struct {
	Version string
	c       *C.lib
}

// Load opens each zstd-VERSION.dylib (or .so) in dir, newest first.
func Load(dir string) ([]Lib, error) {
	paths, _ := filepath.Glob(filepath.Join(dir, "zstd-*.*"))
	slices.Sort(paths)
	slices.Reverse(paths)
	var libs []Lib
	for _, p := range paths {
		v := strings.TrimPrefix(strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)), "zstd-")
		cs := C.CString(p)
		if l := C.load(cs); l != nil {
			libs = append(libs, Lib{v, l})
		} else {
			fmt.Println("# not loaded:", v)
		}
		C.free(unsafe.Pointer(cs))
	}
	if len(libs) == 0 {
		return nil, fmt.Errorf("no zstd-VERSION libraries in %s", dir)
	}
	return libs, nil
}

// Setting is everything besides the release that decides libzstd's output.
type Setting struct {
	Level     int
	WindowLog int  // 0 for the level's own
	LDM       bool // --long
	Workers   int  // 0 is one thread; above 0 splits the input in jobs, however many there are
	Checksum  bool
	Pledged   bool // the size was known before the start
	OneShot   bool
	Chunk     int
}

// Encode is how many of want's bytes the setting gives before one differs, from plain's first n.
func (l Lib) Encode(plain []byte, n int, want []byte, s Setting) (same int64, exact bool) {
	b := func(v bool) C.int {
		if v {
			return 1
		}
		return 0
	}
	if s.Chunk == 0 {
		s.Chunk = 128 << 10
	}
	var src *C.char
	if len(plain) > 0 {
		src = (*C.char)(unsafe.Pointer(&plain[0]))
	}
	var ex C.int
	r := C.encode(l.c, src, C.size_t(n), C.ulonglong(len(plain)), (*C.char)(unsafe.Pointer(&want[0])), C.size_t(len(want)),
		C.int(s.Level), C.int(s.WindowLog), b(s.LDM), C.int(s.Workers), b(s.Checksum), b(s.Pledged), b(s.OneShot), C.size_t(s.Chunk), b(n == len(plain)), &ex)
	return int64(r), ex != 0
}

func (l Lib) FrameSize(b []byte) int {
	return int(C.frameSize(l.c, unsafe.Pointer(&b[0]), C.size_t(len(b))))
}

// Produce is all the setting makes of plain, nil on an error. It has no checksum.
func (l Lib) Produce(plain []byte, s Setting) []byte {
	b := func(v bool) C.int {
		if v {
			return 1
		}
		return 0
	}
	out := make([]byte, len(plain)+len(plain)/128+1024)
	r := C.produce(l.c, (*C.char)(unsafe.Pointer(&plain[0])), C.size_t(len(plain)), (*C.char)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		C.int(s.Level), C.int(s.WindowLog), b(s.LDM), C.int(s.Workers), b(s.Pledged), b(s.OneShot), C.size_t(s.Chunk))
	if r < 0 {
		return nil
	}
	return out[:r]
}
