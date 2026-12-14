// The C face of rapidgzip's parallel reader over a Go io.ReaderAt. The deflate stream is
// read as a zlib stream (a 2-byte header before it, a 4-byte trailer after, checksums off):
// rapidgzip tries raw deflate only after gzip and zlib headers, and about 1 stream in 31
// starts with bytes a zlib header check accepts.
#include "rgz.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

// macOS's mach/vm_param.h, which rapidgzip's headers pull in, defines BYTE_SIZE, a
// constant's name in rapidgzip: included first, its guard keeps it from coming back.
#ifdef __APPLE__
#include <mach/vm_param.h>
#undef BYTE_SIZE
#endif
#include <rapidgzip/ParallelGzipReader.hpp>

extern "C" int rgzGoRead(uintptr_t h, uint64_t pos, void *p, size_t n);

namespace {

constexpr uint64_t kHeader = 2;
constexpr uint64_t kTrailer = 4;
const unsigned char kZlibHeader[kHeader] = {0x78, 0x9c};

// GoFile is the zlib stream: header, the Go reader's deflate stream, zero trailer.
class GoFile : public rapidgzip::FileReader {
public:
	GoFile(uintptr_t h, uint64_t size) : m_h(h), m_size(size + kHeader + kTrailer) {}

	void close() override { m_closed = true; }
	bool closed() const override { return m_closed; }
	bool eof() const override { return m_pos >= m_size; }
	bool fail() const override { return m_fail; }
	int fileno() const override { return -1; }
	bool seekable() const override { return true; }

	size_t read(char *buf, size_t n) override {
		n = static_cast<size_t>(std::min<uint64_t>(n, m_size - std::min(m_pos, m_size)));
		size_t done = 0;
		while (done < n) {
			const uint64_t p = m_pos + done;
			if (p < kHeader) {
				buf[done++] = static_cast<char>(kZlibHeader[p]);
			} else if (p >= m_size - kTrailer) {
				buf[done++] = 0;
			} else {
				const size_t k = static_cast<size_t>(std::min<uint64_t>(n - done, m_size - kTrailer - p));
				if (rgzGoRead(m_h, p - kHeader, buf + done, k) != 0) {
					m_fail = true;
					throw std::runtime_error("reading the deflate stream failed");
				}
				done += k;
			}
		}
		m_pos += done;
		return done;
	}

	size_t seek(long long off, int origin) override {
		long long base = origin == SEEK_CUR ? static_cast<long long>(m_pos)
		                 : origin == SEEK_END ? static_cast<long long>(m_size) : 0;
		m_pos = static_cast<uint64_t>(std::clamp<long long>(base + off, 0, static_cast<long long>(m_size)));
		return m_pos;
	}

	std::optional<size_t> size() const override { return m_size; }
	size_t tell() const override { return m_pos; }
	void clearerr() override { m_fail = false; }

protected:
	rapidgzip::UniqueFileReader cloneRaw() const override {
		auto f = std::make_unique<GoFile>(m_h, m_size - kHeader - kTrailer);
		f->m_pos = m_pos;
		return f;
	}

private:
	uintptr_t m_h;
	uint64_t m_size;
	uint64_t m_pos{0};
	bool m_closed{false};
	bool m_fail{false};
};

using Reader = rapidgzip::ParallelGzipReader<rapidgzip::ChunkData>;

void set_err(char *err, size_t cap, const char *msg) { snprintf(err, cap, "%s", msg); }

} // namespace

struct rgz {
	std::unique_ptr<Reader> r;
	uint64_t size;  // of the deflate stream
};

extern "C" rgz *rgz_open(uintptr_t h, uint64_t size, size_t threads, uint64_t chunk, char *err, size_t errcap) {
	try {
		auto r = std::make_unique<Reader>(std::make_unique<GoFile>(h, size), threads, chunk);
		r->setCRC32Enabled(false);
		return new rgz{std::move(r), size};
	} catch (const std::exception &e) {
		set_err(err, errcap, e.what());
	} catch (...) {
		set_err(err, errcap, "unknown C++ exception");
	}
	return nullptr;
}

extern "C" int64_t rgz_read(rgz *r, void *buf, size_t n, char *err, size_t errcap) {
	try {
		return static_cast<int64_t>(r->r->read(static_cast<char *>(buf), n));
	} catch (const std::exception &e) {
		set_err(err, errcap, e.what());
	} catch (...) {
		set_err(err, errcap, "unknown C++ exception");
	}
	return -1;
}

extern "C" size_t rgz_checkpoints(rgz *r, uint64_t *bits, uint64_t *plain, size_t cap) {
	// Boundaries are of the zlib stream: shift them back to the deflate stream's, and drop
	// what lies outside it (the trailer's end).
	const auto offsets = r->r->availableBlockOffsets();
	const uint64_t end = (kHeader + r->size) * 8;
	size_t i = 0;
	for (const auto &[bit, pos] : offsets) {
		if (bit < kHeader * 8 || bit >= end) {
			continue;
		}
		if (i < cap) {
			bits[i] = bit - kHeader * 8;
			plain[i] = pos;
		}
		i++;
	}
	return i;
}

extern "C" void rgz_close(rgz *r) { delete r; }
